window.SOC_addTechniques([
  { id: 'T1190', name: 'T1190 Exploit Public-Facing Application' },
  { id: 'T1210', name: 'T1210 Exploitation of Remote Services' },
  { id: 'T1203', name: 'T1203 Exploitation for Client Execution' },
  { id: 'T1133', name: 'T1133 External Remote Services' },
  { id: 'T1204.002', name: 'T1204.002 User Execution: Malicious File' },
  { id: 'T1204', name: 'T1204 User Execution' }
]);

window.SOC_addAlerts([
  { id: 'w12-queue', week: 12, title: 'Vulnerability desk (Week 12 Tuesday)', note: 'Tuesday 2027-03-30, vulnerability desk. Disposition: true positive = a real exposure that still needs action; benign true positive = real, but already fixed or handled and verified; false positive = the finding is not real. Severity = the VM-STD-04 priority, not the scanner severity: these tickets are exposures, not incidents, so VM-STD-04 replaces the Week 1 incident severity table here. Technique = how an attacker would exploit the flaw (for a false positive or a benign true positive, None is also accepted). Escalate = Yes when the ticket needs something Tier 1 cannot decide alone: an emergency change, a vulnerability flash to the CISO and CIO, or an exception or risk decision under VM-STD-06. Model answers are shown after each submission.' }
], [
{
  id: 'KST-12101', set: 'w12-queue', time: '2027-03-30 07:05 CDT', source: 'Threat intel feed (CISA KEV)', toolSeverity: 'High',
  title: 'New KEV entry matches software inventory: backup console deserialization RCE',
  context: [['Asset', 'KST-BKP-01 (backup server 10.20.6.10), criticality Critical, exposure Internal'], ['Product', 'Stoneridge Backup console (inventory: 12.1.2)'], ['Owner', 'Server Ops (jsmith)'], ['Open findings on asset', 'F-09 console authentication bypass (KEV, due 2027-04-09), F-27 TLS memory disclosure']],
  evidence: `KEV catalog entry added 2027-03-30
  cveID:                      KCVE-2027-24410
  vulnerabilityName:          Stoneridge Backup console deserialization remote code execution
  dateAdded:                  2027-03-30
  dueDate:                    2027-04-20
  knownRansomwareCampaignUse: Known
  requiredAction:             Apply the vendor update (12.1.4) or disconnect the console.
Vendor advisory: CVSS 3.1 9.8 (AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H). Affected 12.0.0 to 12.1.3.
Scanner: no check for KCVE-2027-24410 yet (plugin feed expected 2027-04-01).`,
  pivots: [['Scanner Hosts tab (host details)','KST-BKP-01 port 9443/tcp: Stoneridge Backup console 12.1.2 (weekly scan of 2027-03-28).'], ['Change calendar', 'CHG-2440 (normal, CAB today 10:00): install console 12.1.3 on KST-BKP-01 in the Saturday 2027-04-03 22:00-02:00 window to fix F-09. 12.1.3 is still affected by the new entry.'], ['Kestrel vulnerability flash rule', 'A flash goes to the CISO, CIO, IT operations and the owner within one business day when a CVE in a product Kestrel runs is being actively exploited.']],
  links: [{ label: 'Open the weekly scan in the Scanner (Hosts tab)', tool: 'scanner', scenario: 'w12-kestrel' }, { label: 'Search the open findings on KST-BKP-01', tool: 'search', q: '| inputlookup kestrel_findings_40 | search asset="KST-BKP-01" | table id title cvss31 epss kev kev_due', datasets: ['w12-kestrel-findings-40'] }],
  answer: { disposition: 'tp', severity: 'P1', techniques: ['T1210'], escalate: true },
  explain: 'The scanner has no check yet, but the host\'s open ports on the Hosts tab show console 12.1.2 and the advisory says 12.0.0 to 12.1.3 are affected: Kestrel is exposed, so true positive. VM-STD-04: KEV gives base likelihood 5, Internal subtracts 1 (L = 4); a Critical asset with CVSS 9.8 gives I = 5; R = 20, P1. The deadline is the earlier of 7 days (2027-04-06) and the KEV due date (2027-04-20), so 2027-04-06. Saturday\'s normal window meets it: amend CHG-2440 at today\'s CAB to install 12.1.4, which fixes both F-09 and the new entry. Escalate for the vulnerability flash: this is active exploitation, with known ransomware use, of the server that is Kestrel\'s last line of recovery. The lesson: no scanner finding does not mean not vulnerable.'
},
{
  id: 'KST-12102', set: 'w12-queue', time: '2027-03-30 07:40 CDT', source: 'VM ticketing (vendor response)', toolSeverity: 'Medium',
  title: 'Integrator will not patch SMBv1 flaw on Plant 1 HMIs',
  context: [['Assets', 'KST-HMI-03 (10.50.20.13) and KST-HMI-04 (10.50.20.14), criticality Critical, exposure Restricted'], ['Finding', 'Embedded OS SMBv1 remote code execution, CVSS 3.1 8.1, EPSS 0.94877, KEV due 2022-05-03'], ['Owner', 'Plant OT (Plant 1 manager)']],
  evidence: `From: Brightline Controls support
Re: RFI-0412 SMBv1 fix for ViewStation 6.4 panels
"The embedded OS image certified for ViewStation 6.4 is out of support and will not
receive the SMBv1 update. Installing it, or disabling SMBv1, voids support: Line 3 and
Line 4 load recipe files from the panel share over SMBv1. The fix is the ViewStation 8.2
panel replacement scheduled for the June shutdown."`,
  pivots: [['Scanner (Plant 1 HMI safe-check scan, 2027-03-28)', 'Solution type for the SMBv1 finding on both HMIs: WillNotFix.'], ['OT boundary firewall policy', 'No rule allows tcp/445 to the HMIs from outside OT except rule 60 (Plant 2 users to all of OT, any service).'], ['VM-STD-06', 'P1 or P2 exception on a Critical asset: approval by the asset owner and the CISO; maximum 90 days for P2.']],
  links: [{ label: 'Open the HMI scan in the Scanner', tool: 'scanner', scenario: 'w12-kestrel' }, { label: 'Search the HMI findings (300-finding export)', tool: 'search', q: '| inputlookup kestrel_findings_300 | search asset="KST-HMI-*" | table id asset vuln_id title cvss31 kev kev_due patch_available', datasets: ['w12-kestrel-findings-300'] }],
  answer: { disposition: 'tp', severity: 'P2', techniques: ['T1210'], escalate: true },
  explain: 'A real, KEV-listed flaw with no fix coming: true positive. VM-STD-04: KEV 5, Restricted -2 (L = 3); Critical asset with CVSS 8.1 (I = 5); R = 15, P2. The vendor answer is exactly what the scanner\'s WillNotFix solution type predicted, so the finding goes to the exception track, not a sprint. Escalate: a P2 exception on a Critical asset needs the Plant 1 manager and the CISO under VM-STD-06. Compensating controls to propose: block tcp/445 to the HMIs at the OT boundary except from the recipe workstation that needs it, remove rule 60, and alert on any SMB session to the HMIs from another source. Inhibitors to name: legacy system, proprietary system, MOU with the integrator, and business process interruption.'
},
{
  id: 'KST-12103', set: 'w12-queue', time: '2027-03-30 08:02 CDT', source: 'VM ticketing (exception register)', toolSeverity: 'Medium',
  title: 'Risk exception expired: KST-HMI-03 project-transfer flaw',
  context: [['Exception', 'EX-2026-031 for VM-1001 (unsupported HMI runtime, F-10), P2'], ['Asset', 'KST-HMI-03 (10.50.20.13), Plant 1 Line 3, Critical, Restricted'], ['Approved', '2026-12-29 by the Plant 1 manager and CISO Priya Natarajan, 90 days']],
  evidence: `Exception register, EX-2026-031
  Status:            EXPIRED 2027-03-29
  Controls listed:   (1) only the OT jump hosts reach tcp/7740 (rule 30)
                     (2) project-transfer service stopped when no transfer is planned
                     (3) boundary sensor alert on any other source reaching tcp/7740
  Last verification: 2027-02-14 (March verification not recorded)
  Remediation plan:  ViewStation 8.2 panel replacement, Plant 1 shutdown, completes 2027-06-18`,
  pivots: [['OT boundary firewall log', 'Allowed sessions to 10.50.20.13 tcp/7740 in March come from five sources, not two. Run the search to see which rules let them in.'], ['Boundary sensor', 'No alert was raised for tcp/7740 in March: the rule watches only the HMI VLAN gateway, not traffic arriving through the firewall.']],
  links: [{ label: 'Search the OT boundary firewall (March)', tool: 'search', q: 'index=network sourcetype=kestrel:otfw dst_ip=10.50.20.13 dst_port=7740 action=allow earliest=03/01/2027:00:00:00 latest=03/31/2027:00:00:00 | stats count AS sessions BY src_ip, rule | sort - sessions', datasets: ['w12-kst-ot-fw-2027-03'] }, { label: 'Score F-10 for Kestrel in the CVSS Calculator', tool: 'cvss', scenario: 'w12-environmental' }, { label: 'Open the HMI scan in the Scanner', tool: 'scanner', scenario: 'w12-kestrel' }],
  answer: { disposition: 'tp', severity: 'P2', techniques: ['T1210'], escalate: true },
  explain: 'The flaw is still there and the exception that covered it has lapsed, so the risk is unmanaged today: true positive, P2 (KEV 5, Restricted -2, Critical 5: R = 15). Worse, control 1 is false. The firewall log shows engineering workstations reaching tcp/7740 through rule 40 and an unregistered Plant 2 address through rule 60, and control 3 never fired. Escalate: only the asset owner and the CISO can renew a P2 exception on a Critical asset, and they must be told the controls failed. The renewal must re-verify every control first, remove rules 40 and 60, open an investigation ticket for that Plant 2 address, and expire no later than 2027-06-18.'
},
{
  id: 'KST-12104', set: 'w12-queue', time: '2027-03-30 08:30 CDT', source: 'VM ticketing (SLA monitor)', toolSeverity: 'High',
  title: 'SLA breach: P1 ticket VM-1025 open 114 days',
  context: [['Ticket', 'VM-1025, mail server SSRF chained to RCE (KEV), opened 2026-12-06'], ['Asset', 'KST-EXCH-HYB-01 (10.20.2.40), High, Internet-facing (published for mail flow)'], ['Owner', 'Server Ops']],
  evidence: `SLA monitor  2027-03-30 08:30 CDT
VM-1025  P1  SLA 7 days  age 114 days  status Open  KEV dueDate 2026-11-25
Last ticket update: 2027-01-09 "Update failed again, will retry." (jsmith)
No change request linked since 2027-01-09.`,
  pivots: [['Scanner (weekly credentialed scan, 2027-03-28)', 'The registry check still reports the vulnerable build. Update history shows the November 2026 security update failed on 2026-12-12 and 2027-01-09 and was rolled back; no attempt since.'], ['Kestrel vulnerability flash rule', 'A flash is sent when an overdue KEV finding passes 30 days late.'], ['Exception register', 'No exception exists for VM-1025.']],
  links: [{ label: 'Search the remediation tickets for VM-1025', tool: 'search', q: '| inputlookup kestrel_vm_tickets_2027q1 | search ticket="VM-1025" OR (asset="KST-EXCH-HYB-01" AND status="Open")', datasets: ['w12-kestrel-vm-tickets-2027q1'] }, { label: 'Open the weekly scan in the Scanner', tool: 'scanner', scenario: 'w12-kestrel' }],
  answer: { disposition: 'tp', severity: 'P1', techniques: ['T1190'], escalate: true },
  explain: 'An actively exploited flaw on an internet-facing mail server has been open for 114 days against a 7-day SLA, and its KEV due date passed four months ago: true positive, P1. Nobody has tried to fix it since January and there is no exception, so this is a governance failure, not a technical one. Escalate: the flash rule applies (more than 30 days late on a KEV finding), and the decision it needs (vendor support case, an emergency change, or a mitigation such as blocking the vulnerable web access path at the perimeter) belongs to the CIO and CISO. Do not reset the SLA clock and do not lower the priority because the ticket is old.'
},
{
  id: 'KST-12105', set: 'w12-queue', time: '2027-03-30 09:10 CDT', source: 'Endpoint agent (offline scan import)', toolSeverity: 'High',
  title: 'Critical 9.8 on isolated IT lab PC: remote management agent RCE',
  context: [['Asset', 'KST-IT-WS-020 (IT restore-test PC), criticality Low, exposure Isolated'], ['Finding', 'Remote management agent unauthenticated remote code execution, CVSS 3.1 9.8, EPSS 0.71230 (2027-03-28), not in KEV'], ['Owner', 'IT operations']],
  evidence: `Offline agent scan, collected by USB on 2027-03-29 and imported 2027-03-30
  Host:     KST-IT-WS-020
  Finding:  Remote management agent 9.4.1 unauthenticated RCE (fixed in 9.4.3)
  CVSS 3.1: 9.8 (AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H)   Severity: Critical`,
  pivots: [['CMDB', 'KST-IT-WS-020: IT test lab, no network adapter enabled, used to test restores from offline backup media. Holds no production data.'], ['Network access control', 'The PC\'s MAC address has not appeared on any switch port in 90 days.'], ['IT operations', 'Restore tests use offline media only. The agent is left over from the original image.']],
  links: [{ label: 'Search the 40 findings for the other isolated asset', tool: 'search', q: '| inputlookup kestrel_findings_40 | search exposure="Isolated" | table id asset title cvss31 epss kev', datasets: ['w12-kestrel-findings-40'] }, { label: 'Score an isolated asset in the CVSS Calculator (X-01)', tool: 'cvss', scenario: 'w12-environmental' }],
  answer: { disposition: 'tp', severity: 'P4', techniques: ['T1210', 'none'], escalate: false },
  explain: 'The flaw is real, so true positive, but the risk is low. VM-STD-04: EPSS 0.71 gives base likelihood 4, Isolated subtracts 3 (L = 1); Low criticality (I = 2); R = 2, P4. A high EPSS predicts attacks somewhere on the internet, not on a PC with no network path. Treat it as business as usual: remove the unused agent the next time the PC is maintained, and add a note that the finding must be re-scored if the PC is ever connected. No escalation.'
},
{
  id: 'KST-12106', set: 'w12-queue', time: '2027-03-30 09:35 CDT', source: 'VM ticketing (owner update)', toolSeverity: 'Medium',
  title: 'Owner downgraded a Medium web finding to P3 and deferred it to May',
  context: [['Finding', 'F-24 web framework path traversal discloses configuration files, CVSS 3.1 5.3, EPSS 0.44700 (percentile 0.98363), KEV due 2027-04-14'], ['Asset', 'KST-WEB-01 (172.16.10.10, public web), High, Internet-facing'], ['Owner', 'App Dev']],
  evidence: `Ticket update 2027-03-30 09:31 CDT (App Dev)
  Priority changed P1 -> P3: "Scanner says Medium (5.3). Will fix in the May release."
Scanner result (2027-03-28, QoD 99):
  GET /static/..%2f..%2fconfig/app.ini -> HTTP 200, application configuration file`,
  pivots: [['CISA KEV', 'Entry added 2027-03-24, due 2027-04-14. A vulnerability flash for it was sent on 2027-03-24.'], ['Change calendar', 'CAB today 10:00. Next server window Saturday 2027-04-03 22:00-02:00.'], ['Fix options', 'Framework update 4.2.9; or, as a mitigation, reject encoded dot-dot paths at the reverse proxy.']],
  links: [{ label: 'Search F-24 with your VM-STD-04 search', tool: 'search', q: '| inputlookup kestrel_findings_40 | search id="F-24" | table id asset criticality exposure cvss31 epss kev kev_due', datasets: ['w12-kestrel-findings-40'] }, { label: 'Add the threat evidence in the CVSS Calculator (X-02)', tool: 'cvss', scenario: 'w12-environmental' }, { label: 'Open the finding in the Scanner', tool: 'scanner', scenario: 'w12-kestrel' }],
  answer: { disposition: 'tp', severity: 'P1', techniques: ['T1190'], escalate: false },
  explain: 'CVSS calls it Medium, and it stays Medium even with E:A, but VM-STD-04 decides priority: KEV gives L = 5, the High asset with CVSS below 7.0 gives I = 3, R = 15, and the KEV internet-facing override makes it P1. A confirmed read of the configuration file (QoD 99) on the public web server, with attackers using the flaw, cannot wait until May. True positive, P1: put the priority back with the reason, raise a normal change at today\'s CAB for Saturday\'s window (inside the 7-day SLA ending 2027-04-04 and the KEV date), and apply the proxy rule today as a mitigation. No escalation: the flash was already sent and the normal path meets the deadline. Escalate only if App Dev refuses.'
},
{
  id: 'KST-12107', set: 'w12-queue', time: '2027-03-30 10:15 CDT', source: 'Scanner (verification rescan)', toolSeverity: 'High',
  title: 'Ticket marked resolved, but verification rescan still detects VPN flaw',
  context: [['Ticket', 'VM-1068, VPN firmware update missing (KEV), F-01, P1'], ['Asset', 'KST-VPN-01 (172.16.10.5, public 203.0.113.12), Critical, Internet-facing'], ['Owner', 'Network']],
  evidence: `VM-1068 status changed to Resolved 2027-03-30 04:05 UTC (Network): "Firmware 7.2.6 installed."
Verification rescan 2027-03-30 12:10 UTC, KST-VPN-01 443/tcp:
  SSL VPN Portal Pre-Authentication Command Injection (KCVE-2027-18820)  9.8 Critical
  Running firmware 7.2.4 build 1180; 7.2.6 build 1302 staged, not active (reboot pending)
KEV dueDate 2027-04-02`,
  pivots: [['Network team', 'The image was staged in the emergency window but the reboot was postponed: a reboot drops every VPN session for about 20 minutes and nobody approved a daytime outage.'], ['Change calendar', 'Next normal server window Saturday 2027-04-03, after the KEV due date.']],
  links: [{ label: 'Compare the 28 March scan with the verification rescan', tool: 'scanner', scenario: 'w12-kestrel' }, { label: 'Search the VPN ticket', tool: 'search', q: '| inputlookup kestrel_vm_tickets_2027q1 | search asset="KST-VPN-01"', datasets: ['w12-kestrel-vm-tickets-2027q1'] }],
  answer: { disposition: 'tp', severity: 'P1', techniques: ['T1190', 'T1133'], escalate: true },
  explain: 'Installed is not running. The rescan, not the owner\'s note, decides closure, and the vulnerable firmware is still active on the internet-facing VPN: true positive, P1 (L = 5, I = 5, R = 25). Reopen VM-1068 with the rescan as evidence; the SLA clock keeps running from 2027-03-28. Escalate: the reboot needs an approved outage before the 2027-04-02 KEV due date, which only the emergency CAB can give (the flash already asked for an evening outage). Keep the URL-path block in place until the rescan comes back clean.'
},
{
  id: 'KST-12108', set: 'w12-queue', time: '2027-03-30 10:50 CDT', source: 'Scanner (non-credentialed quick check)', toolSeverity: 'High',
  title: 'OpenSSH race condition RCE on KST-ELASTIC-01',
  context: [['Asset', 'KST-ELASTIC-01 (10.20.3.16, Elastic Security, Ubuntu 22.04), High, Internal'], ['Scan', '2027-03-29 quick check, non-credentialed'], ['Finding', 'OpenSSH signal handler race condition RCE (KCVE-2026-31877), CVSS 8.1, QoD 80, detection method: banner']],
  evidence: `22/tcp  OpenSSH Signal Handler Race Condition RCE (KCVE-2026-31877)  8.1 High  QoD 80
  Installed version: 8.9p1 (from banner SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.13)
  Fixed version: 9.8p1`,
  pivots: [['Weekly credentialed scan (2027-03-28)', 'SSH login as svc_scan succeeded on KST-ELASTIC-01; the local package checks report no OpenSSH finding.'], ['Package inventory', 'openssh-server 1:8.9p1-3ubuntu0.13. The distribution advisory for KCVE-2026-31877 lists 1:8.9p1-3ubuntu0.10 as the fixed package for 22.04.']],
  links: [{ label: 'Compare the quick check with the weekly credentialed scan', tool: 'scanner', scenario: 'w12-kestrel' }],
  answer: { disposition: 'fp', severity: 'P4', techniques: ['none', 'T1210'], escalate: false },
  explain: 'The quick check read the version from the SSH banner (QoD 80). Ubuntu backports fixes without changing the upstream version number, so 8.9p1 says nothing about whether the fix is in. The credentialed scan read the installed package, which is newer than the fixed build in the advisory, and reported nothing: false positive, P4. Mark it as a false positive in the scanner with that evidence so it does not reopen, and prefer credentialed results for Linux hosts. Technique: None, or Exploitation of Remote Services (T1210), the attack the check was written to find.'
},
{
  id: 'KST-12109', set: 'w12-queue', time: '2027-03-30 11:40 CDT', source: 'VM ticketing (SLA monitor)', toolSeverity: 'Medium',
  title: 'KEV due date today: Office RCE on KST-FIN-WS-014 still open',
  context: [['Finding', 'F-16 Office document remote code execution, CVSS 3.1 7.8, EPSS 0.57340, KEV due 2027-03-30'], ['Asset', 'KST-FIN-WS-014 (10.10.20.15, accounts payable), Medium, Internal'], ['Owner', 'Desktop Support']],
  evidence: `SLA monitor  2027-03-30 11:40 CDT
F-16  KST-FIN-WS-014  KEV dueDate 2027-03-30 (today)  remediation status: Open`,
  pivots: [['Endpoint management', 'March Office update installed on KST-FIN-WS-014 on 2027-03-29 21:14 UTC (ring 2 of standard change CHG-2417).'], ['Verification rescan (2027-03-30 12:10 UTC)', 'Credentialed scan of KST-FIN-WS-014 no longer reports the Office finding. The archive utility and kernel findings remain.']],
  links: [{ label: 'Compare the 28 March scan with the verification rescan', tool: 'scanner', scenario: 'w12-kestrel' }, { label: 'Search the finding', tool: 'search', q: '| inputlookup kestrel_findings_40 | search asset="KST-FIN-WS-014"', datasets: ['w12-kestrel-findings-40'] }],
  answer: { disposition: 'btp', severity: 'P2', techniques: ['T1203', 'T1204.002', 'T1204', 'none'], escalate: false },
  explain: 'The monitor fired correctly (a KEV finding due today with an open status) and the flaw was real, but it was fixed through an approved standard change the night before and the rescan proves it is gone: benign true positive. Technique: None, or the way an attacker would use an Office flaw (Exploitation for Client Execution, T1203, or User Execution: Malicious File, T1204.002). Its priority is P2 (KEV 5, Internal -1, Medium asset: R = 12). Close the finding now, citing CHG-2417 and the rescan, so it counts as fixed before its KEV due date. The other two findings on the workstation stay open on their own tickets.'
}
]);

window.SOC_WEEKS.push({
  n: 12,
  status: 'ready',
  title: 'Vulnerability management II: prioritization, mitigation, reporting',
  goal: 'Turn hundreds of findings into a remediation plan a CIO will approve.',
  objectives: ['2.3', '2.4', '4.1'],
  tools: ['SOC Console', 'Kestrel Search (SPL)', 'Kestrel CVSS Calculator', 'Kestrel Vulnerability Scanner', 'EPSS, CISA KEV and SSVC'],
  deliverable: 'Remediation plan + VM dashboard + CIO briefing',
  days: [
    {
      n: 1,
      title: 'Prioritization',
      summary: 'Rank 40 findings by CVSS alone, then with EPSS, KEV and asset context, and explain the differences.',
      learn: { html: `
<p>Last week you scanned Kestrel and separated real findings from false positives. The result was a validated findings list. This week answers the question that list always provokes: <strong>what do we fix first, what do we fix later, and what do we do about the things we cannot fix?</strong></p>
<p>It is Monday 2027-03-29. Sunday night's scan (2027-03-28) produced 40 validated findings across Kestrel's servers, workstations, DMZ and plant network. IT operations can patch maybe a dozen things this week without breaking production. CIO Tom Brennan wants a ranked list by end of day. If you sort by the scanner's severity column you will get the order wrong, and today you will see exactly why.</p>

<h4>Severity is not risk</h4>
<div class="lesson-video" data-video="w12d1-cvss-prioritization"></div>
<p>Three words get mixed up in every vulnerability meeting:</p>
<table>
<tr><th>Term</th><th>Meaning</th><th>Kestrel example</th></tr>
<tr><td>Vulnerability</td><td>A weakness that could be exploited.</td><td>The VPN portal accepts a crafted request that runs commands.</td></tr>
<tr><td>Threat</td><td>Someone or something that could exploit it.</td><td>Ransomware crews scanning the internet for that VPN model.</td></tr>
<tr><td>Risk</td><td>The chance that a threat exploits the vulnerability, combined with how bad the result would be.</td><td>High: the portal is on the internet, attacks are happening, and the VPN is the front door to the whole company.</td></tr>
</table>
<p>The working formula is <strong>risk = likelihood x impact</strong>. Likelihood asks "how probable is it that this gets exploited here?" Impact asks "if it is exploited, how much does Kestrel lose?" CVSS, the score your scanner prints, mostly measures the technical severity of the flaw itself. It does not know that one server runs payroll and another is an unplugged test bench. FIRST, the organization that maintains CVSS, says plainly that the Base score is a severity measure and should not be used alone to judge risk.</p>

<h4>CVSS 3.1: what your scanner still shows</h4>
<p>The Common Vulnerability Scoring System (CVSS) gives a 0.0 to 10.0 score and a <strong>vector string</strong> that records how the score was built. Most scanners, many vendor advisories and older NVD records still show version 3.1, so you must read it fluently.</p>
<table>
<tr><th>Metric</th><th>Values</th><th>Question it answers</th></tr>
<tr><td>Attack Vector (AV)</td><td>Network, Adjacent, Local, Physical</td><td>How close must the attacker be?</td></tr>
<tr><td>Attack Complexity (AC)</td><td>Low, High</td><td>Are there conditions outside the attacker's control?</td></tr>
<tr><td>Privileges Required (PR)</td><td>None, Low, High</td><td>What access does the attacker need first?</td></tr>
<tr><td>User Interaction (UI)</td><td>None, Required</td><td>Must a user do something?</td></tr>
<tr><td>Scope (S)</td><td>Unchanged, Changed</td><td>Can the impact spread beyond the vulnerable component?</td></tr>
<tr><td>Confidentiality, Integrity, Availability (C, I, A)</td><td>High, Low, None</td><td>How much damage to each?</td></tr>
</table>
<p>A 3.1 vector looks like <code>CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H</code>. That reads: reachable over the network, easy, no login, no user action, impact stays in the component, and total loss of confidentiality, integrity and availability. It scores 9.8. Change S:U to S:C and it scores 10.0. Version 3.1 also has Temporal metrics (Exploit Code Maturity, Remediation Level, Report Confidence) and Environmental metrics, but almost nobody fills them in, so the number on the scanner is nearly always the Base score.</p>
<p>The qualitative scale is the same in 3.1 and 4.0: None 0.0, Low 0.1-3.9, Medium 4.0-6.9, High 7.0-8.9, Critical 9.0-10.0.</p>

<h4>CVSS 4.0: the current standard</h4>
<p>FIRST published CVSS 4.0 in November 2023. NVD and many vendors now publish 4.0 vectors, and CySA+ V4 expects you to know them. Version 4.0 has four metric groups.</p>
<table>
<tr><th>Group</th><th>Metrics</th><th>Who sets it</th></tr>
<tr><td>Base: Exploitability</td><td>Attack Vector (AV), Attack Complexity (AC), Attack Requirements (AT), Privileges Required (PR), User Interaction (UI)</td><td>Vendor or researcher</td></tr>
<tr><td>Base: Vulnerable System impact</td><td>VC, VI, VA (confidentiality, integrity, availability of the vulnerable system)</td><td>Vendor or researcher</td></tr>
<tr><td>Base: Subsequent System impact</td><td>SC, SI, SA (impact on other systems beyond it)</td><td>Vendor or researcher</td></tr>
<tr><td>Threat</td><td>Exploit Maturity (E): Attacked, POC, Unreported, Not Defined</td><td>Consumer, updated over time</td></tr>
<tr><td>Environmental</td><td>Security requirements CR, IR, AR, plus Modified Base metrics (MAV, MAC, MAT, MPR, MUI, MVC, MVI, MVA, MSC, MSI, MSA)</td><td>Consumer (you)</td></tr>
<tr><td>Supplemental</td><td>Safety (S), Automatable (AU), Recovery (R), Value Density (V), Vulnerability Response Effort (RE), Provider Urgency (U)</td><td>Vendor or consumer; extra context only</td></tr>
</table>
<p>What changed from 3.1, and why it matters to an analyst:</p>
<ul>
<li><strong>Attack Requirements (AT)</strong> is new. AT:P (Present) means the attack depends on a deployment or execution condition the attacker does not control, such as winning a race condition or being in a man-in-the-middle position. AT:N means no such condition. Attack Complexity now covers only defenses the attacker must defeat, such as address randomization.</li>
<li><strong>User Interaction</strong> has three values: None, Passive (the user does something ordinary and involuntary, such as viewing a page that hosts stored cross-site scripting), and Active (the user must take a specific, conscious action, such as importing a file or clicking through a warning).</li>
<li><strong>Scope is gone.</strong> Instead, impact is split into the <em>vulnerable system</em> (VC, VI, VA) and <em>subsequent systems</em> (SC, SI, SA). A stored XSS flaw in the customer portal typically has no direct impact on the portal server but some impact on the visitor's browser session, so it is written VC:N/VI:N/VA:N/SC:L/SI:L/SA:N.</li>
<li><strong>Temporal became Threat</strong> and only Exploit Maturity remains. Remediation Level and Report Confidence were removed. When E is Not Defined, the score assumes the worst case (Attacked). Setting E:U (no known exploitation or public proof of concept) lowers the score.</li>
<li><strong>Supplemental metrics never change the score.</strong> They add context. Automatable (AU:Y means an attacker can automate steps 1-4 of the kill chain: reconnaissance, weaponization, delivery, exploitation) and Safety (S:P means exploitation could injure people) are the two you will use most, especially for the plant.</li>
<li><strong>The math is a lookup, not a formula.</strong> 4.0 groups vectors into equivalence classes called macrovectors, ranked by experts, then interpolates within the class. You cannot compute a 4.0 score by hand: use a calculator that implements FIRST's method. The Kestrel CVSS Calculator in this site does, and it shows the macrovector behind every score.</li>
</ul>

<h4>Naming the score you report</h4>
<p>Version 4.0 asks you to say which groups went into a score:</p>
<table>
<tr><th>Name</th><th>Metric groups used</th><th>Typical source</th></tr>
<tr><td>CVSS-B</td><td>Base only</td><td>NVD or the vendor advisory</td></tr>
<tr><td>CVSS-BT</td><td>Base + Threat</td><td>Base plus your threat intel on exploit maturity</td></tr>
<tr><td>CVSS-BE</td><td>Base + Environmental</td><td>Base adjusted for your environment</td></tr>
<tr><td>CVSS-BTE</td><td>Base + Threat + Environmental</td><td>The closest CVSS gets to a risk score for your organization</td></tr>
</table>
<p>If a vendor advisory says "CVSS 9.3" it is a CVSS-B score. If you lower it because the system is reachable only from a restricted administrative segment (MAV:A) and attacks are unreported (E:U), you are reporting a CVSS-BTE score, and you must say so.</p>

<h4>Reading a 4.0 vector</h4>
<p>A 4.0 vector always starts with <code>CVSS:4.0/</code>, then the 11 Base metrics in a fixed order: AV, AC, AT, PR, UI, VC, VI, VA, SC, SI, SA. Optional Threat, Environmental and Supplemental metrics follow. Example from today's lab:</p>
<pre class="data">CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N</pre>
<p>Network, low complexity, no attack requirements, no privileges, no user interaction, high impact on the vulnerable system, none on subsequent systems. This exact vector is a CVSS-B score of 9.3, while the matching 3.1 vector scores 9.8. The same flaw gets a different number in each version, so never compare a 3.1 score with a 4.0 score as if they were the same scale. Record which version you used.</p>
<h4>Threat and Environmental metrics: scoring a finding for Kestrel</h4>
<p>The vendor sets the Base metrics once, for everyone. The Threat and Environmental metrics belong to you, and they are how CVSS itself can say "this flaw matters less, or more, here".</p>
<ul>
<li><strong>Security requirements (CR, IR, AR):</strong> how much confidentiality, integrity and availability matter for this asset, Low, Medium or High. The HMI that runs a production line has a High availability requirement; a test bench with no data has Low requirements for all three.</li>
<li><strong>Modified Base metrics</strong> (MAV, MAC, MPR and the rest; in 4.0 also MAT, MVC to MVA and MSC to MSA): override a Base value when your deployment differs from the vendor's assumption. A service reachable only from a restricted administrative zone can be scored MAV:A (Adjacent); a machine with no network connection, MAV:P or MAV:L. In 4.0, MSI and MSA have an extra value, Safety (S), for exploitation that could injure people.</li>
<li><strong>Exploit Maturity (E):</strong> set it from threat intelligence. A KEV listing is evidence for E:A in 4.0; in 3.1 the closest values are E:F or E:H.</li>
</ul>
<p>Two cautions. Environmental scoring is only as good as the facts behind it: if someone plugs the isolated bench into the network, MAV:P is wrong. And a KEV-listed medium on the internet edge stays a medium whatever you set, because CVSS has no metric for "this is our front door". That is why Kestrel's standard, below, has an override.</p>
<div class="callout"><strong>Exam tip:</strong> Expect questions that give you a vector and ask what a metric means, or which metric changes when the situation changes. Know that AT is about conditions the attacker cannot control, that UI:P and UI:A are different, that SC/SI/SA replaced Scope, and that Supplemental metrics do not change the score.</div>

<h4>EPSS: how likely is exploitation?</h4>
<p>The Exploit Prediction Scoring System (EPSS), also maintained by FIRST, estimates the <strong>probability that a CVE will be exploited in the wild in the next 30 days</strong>. It is a number from 0 to 1, recalculated every day from observed exploitation activity and data about each CVE. It comes with a <strong>percentile</strong>: the share of all scored CVEs with an equal or lower probability.</p>
<p>Read both numbers. Most CVEs have very small probabilities, so a CVE with an EPSS of 0.08 (8 percent) can still sit above the 90th percentile. The probability tells you the absolute chance; the percentile tells you how it compares to everything else.</p>
<p>FIRST publishes the scores every day as a bulk file and through a public API that returns the fields <code>cve</code>, <code>epss</code>, <code>percentile</code> and <code>date</code>. Vulnerability management platforms pull them automatically, which is how the EPSS column got into this week's findings.</p>
<p>Limits you must state when you use EPSS:</p>
<ul>
<li>It only covers published CVEs. A flaw in Kestrel's own portal code, or a misconfiguration, has no EPSS score.</li>
<li>It predicts exploitation activity somewhere on the internet, not success against Kestrel. It knows nothing about your firewall.</li>
<li>It changes daily. Write the date next to every EPSS value in a report.</li>
</ul>

<h4>CISA KEV: is it already being exploited?</h4>
<p>The CISA Known Exploited Vulnerabilities (KEV) catalog lists vulnerabilities with reliable evidence of exploitation in the wild. To be added, a vulnerability needs a CVE ID, evidence of active exploitation, and clear remediation guidance (for example, a vendor update). Each entry includes <code>dateAdded</code>, <code>dueDate</code>, <code>requiredAction</code> and <code>knownRansomwareCampaignUse</code> (Known or Unknown). CISA publishes the catalog as CSV and JSON feeds, which scanners and SIEMs ingest so that a finding is flagged the day its CVE is added.</p>
<p>KEV exists because of <strong>Binding Operational Directive (BOD) 22-01</strong>, issued in November 2021. It requires US federal civilian executive branch agencies to remediate KEV entries by their due dates. The directive set the original timelines (two weeks for CVEs assigned from 2021 on, six months for older CVE IDs) and lets CISA set shorter dates for grave risk. In practice, read the <code>dueDate</code> on each entry rather than computing it. Kestrel is a private company, so BOD 22-01 does not bind it, but Kestrel's standard adopts KEV due dates voluntarily, as CISA recommends for every organization.</p>
<p>KEV is yes-or-no evidence, which makes it the strongest single likelihood signal you have. Its weakness is the reverse: a vulnerability not in KEV is not proven safe. It may be exploited and not yet listed.</p>

<h4>SSVC: a decision tree instead of a number</h4>
<p>Stakeholder-Specific Vulnerability Categorization (SSVC), developed by Carnegie Mellon's CERT Coordination Center with CISA, skips the score and asks a few questions that lead to an action. CISA's version uses four decision points:</p>
<table>
<tr><th>Decision point</th><th>Values</th></tr>
<tr><td>Exploitation</td><td>None, Public PoC, Active</td></tr>
<tr><td>Automatable</td><td>Yes, No (can an attacker automate reconnaissance through exploitation across many targets?)</td></tr>
<tr><td>Technical Impact</td><td>Partial, Total (does the attacker get total control of the vulnerable component?)</td></tr>
<tr><td>Mission and Well-being</td><td>Low, Medium, High (derived from Mission Prevalence and Public Well-being Impact)</td></tr>
</table>
<p>The outcomes:</p>
<table>
<tr><th>Outcome</th><th>Meaning</th></tr>
<tr><td>Track</td><td>No action needed now. Remediate within standard update timelines.</td></tr>
<tr><td>Track*</td><td>Remediate within standard timelines, but the vulnerability has characteristics that justify closer monitoring for changes.</td></tr>
<tr><td>Attend</td><td>Supervisors and management pay attention. Remediate sooner than standard timelines; may involve seeking help or publishing notifications.</td></tr>
<tr><td>Act</td><td>Supervisors and management act now. Remediate as soon as possible, with internal and possibly external notification.</td></tr>
</table>
<p>At the extremes the tree is intuitive: active exploitation, automatable, total impact, high mission impact leads to <strong>Act</strong>; no exploitation, not automatable, partial impact, low mission impact leads to <strong>Track</strong>. For everything in between, follow CISA's published decision tree (many vulnerability platforms build it in) rather than memorizing it. The value of SSVC is that every outcome comes with a reason anyone can audit.</p>

<h4>Asset criticality and exposure</h4>
<p>Impact depends on the asset, and asset context comes from outside the scanner:</p>
<ul>
<li><strong>Criticality</strong> comes from the CMDB (configuration management database) and the business impact analysis. Kestrel tiers assets Critical (domain controllers, ERP, SQL, backups, the VPN, plant HMIs), High, Medium and Low. Backups are Critical because they are what saves the company from ransomware.</li>
<li><strong>Data classification</strong> raises criticality: anything holding payroll, customer or regulated data.</li>
<li><strong>Exposure</strong> is how reachable the asset is. Kestrel uses four levels: Internet-facing (DMZ, cloud, published services), Internal (corporate network), Restricted (the OT network, reachable only through the jump hosts), and Isolated (no network path at all).</li>
</ul>
<p>Exposure is a likelihood factor, criticality is an impact factor. Keep them separate in your head and in your searches.</p>

<h4>Kestrel standard VM-STD-04: the prioritization rule</h4>
<p>Kestrel combines everything above into one repeatable rule. You will apply it in the lab and all week.</p>
<table>
<tr><th>Step</th><th>Rule</th></tr>
<tr><td>1. Base likelihood</td><td>KEV listed = 5. Otherwise EPSS 0.50 or higher = 4, 0.10 to 0.49999 = 3, 0.01 to 0.09999 = 2, below 0.01 = 1. No EPSS (no CVE): custom code flaw confirmed exploitable = 4, configuration weakness = 2.</td></tr>
<tr><td>2. Exposure adjustment</td><td>Internet-facing 0, Internal -1, Restricted -2, Isolated -3. Likelihood L never goes below 1.</td></tr>
<tr><td>3. Impact</td><td>Asset criticality Critical = 5, High = 4, Medium = 3, Low = 2. Subtract 1 if the CVSS 3.1 Base score is below 7.0. Impact I never goes below 1.</td></tr>
<tr><td>4. Risk</td><td>R = L x I (1 to 25).</td></tr>
<tr><td>5. Priority</td><td>R 20-25 = P1, 10-19 = P2, 5-9 = P3, 1-4 = P4.</td></tr>
<tr><td>6. Override</td><td>Any KEV finding on an Internet-facing asset is P1, whatever its R.</td></tr>
<tr><td>7. Ranking order</td><td>By priority band, then R (higher first), then KEV before non-KEV, then higher EPSS, then higher CVSS.</td></tr>
</table>
<table>
<tr><th>Priority</th><th>Remediation SLA from scan date</th></tr>
<tr><td>P1</td><td>7 days, or the KEV due date if that is sooner</td></tr>
<tr><td>P2</td><td>30 days</td></tr>
<tr><td>P3</td><td>90 days</td></tr>
<tr><td>P4</td><td>180 days</td></tr>
</table>

<h4>Worked example: two "criticals"</h4>
<p>Two findings from last quarter's report (scan of 2026-12-13, both fixed since) show the difference.</p>
<p>Finding Q4-11 was a pre-authentication command injection on an internet-facing managed file-transfer appliance. CVSS 3.1 was 9.1. It was in KEV, with EPSS 0.89. Base likelihood 5, internet-facing adds 0, so L = 5. The appliance was Critical (5) and CVSS is above 7.0, so I = 5. R = 25, P1. Its KEV due date was 2026-12-18, sooner than the 7-day P1 SLA (2026-12-20), so the deadline was 2026-12-18.</p>
<p>Finding Q4-03 was an unauthenticated remote code execution in a label-printing agent on a training PC in a classroom with no network connection. CVSS 3.1 was 10.0, the highest number on that report. It was not in KEV and EPSS was 0.0420, so base likelihood is 2. The PC was Isolated (-3), so L would be -1 and is set to the floor of 1. It held training records, Medium criticality, so I = 3. R = 3, P4.</p>
<p>The scanner shouted about Q4-03. The risk was in Q4-11. Notice that Q4-03's CVSS vector still said AV:N: the Base score describes the software, not where you installed it. If you wanted CVSS itself to reflect that the PC is offline, you would set the Environmental metric MAV and report a CVSS-BE score.</p>

<h4>VM-STD-04 in Kestrel Search</h4>
<p>A rule you apply by hand to 40 rows is a rule you will apply wrongly to 300. Kestrel keeps the standard as a saved search over the findings lookup, and each step of the standard becomes one <code>eval</code>:</p>
<pre class="data">| inputlookup kestrel_findings_40
| eval base=case(kev="Y",5, isnull(epss) AND type="Custom code",4, isnull(epss),2,
                 epss&gt;=0.5,4, epss&gt;=0.1,3, epss&gt;=0.01,2, true(),1)
| eval adj=case(exposure="Internet-facing",0, exposure="Internal",-1,
                exposure="Restricted",-2, exposure="Isolated",-3)
| eval L=max(1, base+adj)
| eval I=max(1, case(criticality="Critical",5, criticality="High",4,
                     criticality="Medium",3, criticality="Low",2) - if(cvss31&lt;7,1,0))
| eval R=L*I
| eval P=case(R&gt;=20,"P1", R&gt;=10,"P2", R&gt;=5,"P3", true(),"P4")
| eval P=if(kev="Y" AND exposure="Internet-facing","P1",P)
| eval kev_rank=if(kev="Y",1,0), epss_rank=coalesce(epss,-1)
| sort P, -R, -kev_rank, -epss_rank, -cvss31
| table id asset criticality exposure kev epss cvss31 L I R P</pre>
<p>Read it against the table. <code>case()</code> returns the value of the first condition that is true, so the order of the conditions is the order of the rule: KEV first, then the findings with no EPSS (<code>isnull(epss)</code>, custom code before configuration), then the EPSS bands from the top down. <code>max(1, ...)</code> is the floor. The second <code>eval P</code> is the override, applied after the bands. The two helper fields turn "KEV before non-KEV" and "no EPSS sorts last" into numbers that <code>sort</code> can use. The first time you run it, check a few rows by hand: an <code>eval</code> that misreads one value misranks every finding with that value.</p>

<h4>How analysts get prioritization wrong</h4>
<ul>
<li><strong>Sorting by CVSS and stopping.</strong> You end up patching offline test benches before the VPN.</li>
<li><strong>Treating EPSS as risk.</strong> A 0.9 EPSS on an isolated machine is still a low risk.</li>
<li><strong>Ignoring findings with no CVE.</strong> The customer portal's upload flaw has no CVE, no EPSS and no KEV entry, yet testing confirmed that a web shell can be uploaded through it. Custom code and misconfigurations need human judgment.</li>
<li><strong>Not recording dates and versions.</strong> "EPSS 0.94 (2027-03-28)" and "CVSS 3.1 9.8" are defensible. "EPSS high, CVSS critical" is not.</li>
<li><strong>Letting a KEV due date pass unnoticed.</strong> Kestrel already has KEV findings older than their due dates. That is the first thing an auditor or insurer will ask about.</li>
</ul>
<div class="callout"><strong>Analyst tip:</strong> When two findings share one fix (the same browser update on three machines), the fix is one change ticket even though the findings have different priorities. Rank findings for risk, then group them by fix for the work plan. You will do that on Thursday.</div>
` },
      lab: {
        title: 'Rank 40 findings: CVSS alone vs. VM-STD-04',
        intro: `<p>Sunday's scan of 2027-03-28 produced 40 validated findings. They are loaded in Kestrel Search as the lookup <code>kestrel_findings_40</code>: one row per finding with the asset's criticality and exposure from the CMDB, CVSS 3.1 score and vectors, EPSS and percentile of 2027-03-28, and the KEV flag and due date. Tom Brennan, the CIO, wants to know what gets fixed this week. Rank the findings the way the scanner does (CVSS 3.1 alone), build VM-STD-04 in SPL and compare, then score two findings for Kestrel in the CVSS Calculator. Findings with no CVE have no EPSS value. The CVE numbers are left out because these vulnerabilities are fictional.</p>`,
        steps: [
          { text: 'Open Kestrel Search from this lab and run the preloaded search to see the 40 findings and their fields. Sort by CVSS 3.1 (| sort - cvss31) and write down the top five (task 1). Then search the vec40 field for the attack-requirement value AT:P (task 2).', min: 6 },
          { text: 'Open the CVSS Calculator set "Week 12: scoring findings for Kestrel". Open F-02 and read both vectors, then do exercise X-01 until the check passes. Read the Environmental score (task 3).', min: 7 },
          { text: 'In Kestrel Search, add the VM-STD-04 evals from the lesson one at a time (base, adj, L, I, R, P, override), checking two or three rows by hand after each. Find F-02\'s R (task 4).', min: 12 },
          { text: 'Add the ranking sort and answer tasks 5 to 7. Save the search with Save as, titled "VM-STD-04 priority"; you will reuse it on Thursday.', min: 8 },
          { text: 'In the CVSS Calculator, open F-24 and do exercise X-02 (task 8). Compare the score with the priority your search gave F-24.', min: 5 },
          { text: 'Count the KEV findings already past their due date on the scan date with a where clause on kev and kev_due (task 9).', min: 4 },
          { text: 'Filter your ranked results to the browser flaw that appears on three assets, then to findings that are not in KEV (tasks 10 and 11). Compare your VM-STD-04 top ten with the CVSS-only top five and note the two biggest differences for the Submit step.', min: 10 }
        ],
        search: { datasets: ['w12-kestrel-findings-40'], query: '| inputlookup kestrel_findings_40 | table id asset criticality exposure type cvss31 epss percentile kev kev_due vec40' },
        tools: [
          { id: 'cvss', scenario: 'w12-environmental', label: 'CVSS Calculator: scoring findings for Kestrel' },
          { id: 'cvss', scenario: 'w12-findings40', label: 'CVSS Calculator: all 40 findings' }
        ],
        files: [
          { name: 'kestrel-findings-40.csv', path: 'data/labs/w12/kestrel-findings-40.csv', note: 'The 40 validated findings with both CVSS vectors, EPSS, percentile and KEV due date. Lookup kestrel_findings_40 in Kestrel Search.' }
        ],
        tasks: [
          { q: 'Sorting by CVSS 3.1 Base score alone, which finding is #1? (finding ID)', accept: ['F-02', 'F02', 'F 02'], hint: '| inputlookup kestrel_findings_40 | sort - cvss31 | head 5', explain: 'F-02 is the only 10.0 (the S:C version of the all-high vector). It sits on an offline test bench, which is exactly why CVSS alone misleads.' },
          { q: 'Which finding\'s CVSS 4.0 vector shows AT:P (an attack requirement the attacker cannot control)? (finding ID)', accept: ['F-31', 'F31', 'F 31'], hint: '| inputlookup kestrel_findings_40 | search vec40="*AT:P*" | table id title vec40', explain: 'F-31 is a race condition in the SSH server. In 4.0, winning a race is an attack requirement (AT:P), so AC stays Low. In 3.1 the same condition was expressed as AC:H. Open F-31 in the calculator to see both vectors side by side.' },
          { q: 'Exercise X-01: what is F-02\'s CVSS 3.1 Environmental score once it is scored for Kestrel?', accept: ['5.9', '5.9 medium', '5.9 (medium)', 'medium 5.9', '5.9 medium (environmental)'], hint: 'Load the Base vector, set MAV:P and CR, IR and AR to Low, and check the vector before you read the score.', explain: 'Physical attack vector and Low requirements take the 10.0 Base score down to an Environmental score of 5.9 (Medium). CVSS can express that the bench is offline and unimportant, but only if somebody records those facts, and the scanner never will.' },
          { q: 'Under VM-STD-04, what risk score R does F-02 get?', accept: ['2', 'two', 'r=2', 'r = 2'], hint: 'Add | search id="F-02" to your search, or read its row.', explain: 'Base likelihood 2 (EPSS 0.0211), Isolated -3 gives -1, floored to L = 1. Low criticality gives I = 2. R = 1 x 2 = 2, so P4.' },
          { q: 'Under VM-STD-04, which finding ranks #1? (finding ID)', accept: ['F-01', 'F01', 'F 01'], hint: 'The first row after the ranking sort.', explain: 'F-01 on KST-VPN-01: KEV (5), internet-facing (0), Critical asset with CVSS 9.8 (5). R = 25, the only 25 in the set. Next come F-03, F-09 and F-04 at R = 20, ordered by EPSS because all three are KEV.' },
          { q: 'How many findings are P1 after the override is applied?', accept: ['5', 'five'], hint: 'Add | stats count BY P to your search.', explain: 'F-01, F-03, F-09 and F-04 reach R 20 or more. F-24 has R = 15 but is KEV on internet-facing KST-WEB-01, so the override makes it P1. Total 5.' },
          { q: 'Which finding is P1 only because of the KEV internet-facing override? (finding ID)', accept: ['F-24', 'F24', 'F 24'], hint: 'Look for a P1 row whose R is below 20.', explain: 'F-24 is a CVSS 5.3 path traversal. L = 5, but impact drops to 3 (High asset minus 1 because CVSS is below 7.0), so R = 15. KEV plus internet exposure makes it P1 anyway. A medium CVSS that attackers are actively using on your front door beats a critical CVSS nobody is using.' },
          { q: 'Exercise X-02: what is F-24\'s CVSS 4.0 score once Exploit Maturity is set from the KEV evidence?', accept: ['6.9', '6.9 medium', '6.9 (medium)', 'medium 6.9', '6.9 cvss-bt', '6.9 (cvss-bt)', 'cvss-bt 6.9', '6.9 medium cvss-bt', '6.9 cvss-bt medium'], hint: 'Load the 4.0 Base vector, set E:A, check the vector, and read the score and its label.', explain: '6.9, exactly the Base score, now labeled CVSS-BT. When E is Not Defined, CVSS 4.0 already assumes the worst case (Attacked), so proof of exploitation cannot raise the number; only E:P or E:U lower it. F-24 stays Medium in CVSS, which is why VM-STD-04 needs its KEV internet-facing override.' },
          { q: 'On the scan date (2027-03-28), how many KEV findings are already past their KEV due date?', accept: ['6', 'six'], hint: 'where kev="Y" AND kev_due<"2027-03-28", then stats count. Dates written YYYY-MM-DD compare correctly as text.', explain: 'F-03 (2026-11-25), F-04 (2027-03-16), F-10 (2026-09-01), F-11 (2022-05-03), F-33 (2027-01-05) and F-34 (2026-10-27) are past due. F-16 is due 2027-03-30, so it is not overdue yet. Six overdue KEV findings is the headline for Thursday\'s CIO briefing.' },
          { q: 'The same browser vulnerability appears on three assets (F-17, F-28, F-29). Which of the three ranks highest? (finding ID)', accept: ['F-28', 'F28', 'F 28'], hint: 'Add | search id IN ("F-17", "F-28", "F-29") after your ranking.', explain: 'All three have L = 4 (KEV, Internal). F-28 is on KST-OT-JMP-01, a High asset (I = 4, R = 16). The other two are on Medium workstations (R = 12). The jump host is the only path into the plant, so a browser exploit there is worth more to an attacker.' },
          { q: 'Which is the highest-ranked finding that is NOT in KEV? (finding ID)', accept: ['F-06', 'F06', 'F 06'], hint: 'Add | search kev="N" | head 1 after the ranking sort.', explain: 'F-06, the portal upload flaw, has no CVE, so no EPSS or KEV. As a custom code flaw confirmed exploitable it gets base likelihood 4, internet-facing 0, High asset 4: R = 16, P2, ahead of F-10, F-08 and every other non-KEV finding.' }
        ]
      },
      check: { questions: [
        { q: 'A scanner rates a finding 10.0 Critical on a test bench that has no network connection, and 8.8 High on the internet-facing VPN appliance where the CVE is in CISA KEV. What should the analyst conclude FIRST?', options: ['The 10.0 finding must be fixed first, because the highest CVSS score always carries the highest risk to the business and its data', 'Both should be treated identically, because both are High or Critical and the SLA does not separate the two bands', 'CVSS measures technical severity; risk also depends on exploitation evidence and exposure, so the VPN finding likely ranks higher', 'The KEV finding can wait, because the KEV catalog and its due dates only apply to US federal agencies'], answer: 2, explain: 'CVSS Base is a severity measure. Risk combines likelihood (KEV, exposure) with impact (asset). The VPN finding has proven exploitation and full exposure. KEV entries are useful to everyone even though BOD 22-01 only binds federal civilian agencies.' },
        { q: 'Which CVSS 4.0 metric replaced the 3.1 Scope metric?', options: ['Separate Vulnerable System (VC, VI, VA) and Subsequent System (SC, SI, SA) impact metrics', 'Attack Requirements (AT), which records whether impact crosses into other systems', 'Exploit Maturity (E), which records how far an exploit can reach beyond the system', 'The Supplemental Safety (S) metric, which records impact on people and on other connected systems'], answer: 0, explain: '4.0 dropped Scope and instead records impact on the vulnerable system and on subsequent systems separately. AT is a new exploitability metric; E is the Threat metric; Safety is supplemental.' },
        { q: 'An analyst adjusts a vendor\'s CVSS 4.0 Base score using Exploit Maturity from threat intel and modified metrics for Kestrel\'s network. How should the score be labeled?', options: ['CVSS-B', 'CVSS-BT', 'CVSS-BE', 'CVSS-BTE'], answer: 3, explain: 'Base + Threat (Exploit Maturity) + Environmental (modified metrics) is CVSS-BTE.' },
        { q: 'A vulnerability can only be exploited if the attacker wins a race condition during a specific window, which they cannot control. Which CVSS 4.0 metric value captures this?', options: ['AC:H', 'AT:P', 'UI:A', 'PR:H'], answer: 1, explain: 'In 4.0, conditions outside the attacker\'s control, such as a race condition, are Attack Requirements: AT:P. AC now covers defenses the attacker must bypass.' },
        { q: 'A CVE has an EPSS probability of 0.08 and a percentile of 0.94. What is the BEST interpretation?', options: ['About an 8 percent chance of exploitation activity in the wild in the next 30 days, higher than about 94 percent of scored CVEs', 'A 94 percent chance that the CVE will be exploited against Kestrel within the next 30 days, and an 8 percent chance of failure', 'The CVE has a CVSS score of 8.0 and sits in the 94th percentile of all CVSS scores published by NVD this year', 'The CVE has been exploited 94 times in the last 30 days, in about 8 percent of the organizations EPSS monitors'], answer: 0, explain: 'EPSS is the probability of exploitation activity in the wild in the next 30 days; the percentile ranks it against all scored CVEs. It says nothing about success in your specific environment.' },
        { q: 'A purchasing manager asks why a medium-severity CVE on the public web server was put ahead of a critical CVE on an internal workstation. Which fact BEST justifies it?', options: ['The web server has more CPU, so an exploit there would run faster', 'Medium CVEs are easier to patch, so they are cleared first to cut the count', 'The medium CVE is listed in CISA KEV and the asset is internet-facing', 'The critical CVE has an EPSS percentile above 0.5, which lowers its priority'], answer: 2, explain: 'Evidence of active exploitation on an internet-facing asset is the strongest likelihood signal there is. Ease of patching does not set priority.' },
        { q: 'Which statement about BOD 22-01 is accurate?', options: ['It requires every US company to patch KEV entries within 14 days of CISA adding them to the public catalog', 'It requires federal civilian executive branch agencies to remediate KEV entries by the due dates CISA sets', 'It created CVSS 4.0 and requires federal agencies to report CVSS-BTE scores for every finding', 'It only applies to vulnerabilities with an EPSS above 0.5, which CISA lists in the KEV catalog'], answer: 1, explain: 'BOD 22-01 binds federal civilian executive branch agencies. Private organizations often adopt KEV due dates voluntarily.' },
        { q: 'Using CISA\'s SSVC, a vulnerability is actively exploited, automatable, gives total control, and affects a high mission and well-being system. What is the outcome?', options: ['Track', 'Track*', 'Attend', 'Act'], answer: 3, explain: 'Every decision point is at its worst value, which leads to Act: remediate as soon as possible with management attention and notification.' },
        { q: 'A finding on the customer portal comes from Kestrel\'s own application code and has no CVE. A teammate says it can be ignored because EPSS and KEV have no data. What is the BEST response?', options: ['Agree; without a CVE there is no EPSS or KEV evidence, so its likelihood of exploitation is effectively zero', 'Wait for the vendor to publish a CVE so EPSS and KEV can score the likelihood properly', 'Score it 0.0 in CVSS until it has a CVE, then rescore it once NVD publishes a vector', 'Assign likelihood from validation results and exposure, because EPSS and KEV only cover published CVEs'], answer: 3, explain: 'EPSS and KEV only cover CVEs. Custom code and configuration findings need likelihood from your own validation and exposure. Kestrel has no vendor to wait for: it owns the code.' },
        { q: 'In a CVSS 4.0 vector, a finding shows UI:P. What does that mean?', options: ['Limited, involuntary user interaction is needed, such as viewing a page with stored malicious content', 'A privileged user must take part in the attack, such as an administrator approving a pending change request', 'The user must take a specific conscious action, such as clicking through a warning', 'User interaction is not defined, so the score assumes the worst case for that metric'], answer: 0, explain: 'UI:P (Passive) is limited, involuntary interaction. UI:A (Active) requires a specific conscious action. UI:N needs no user.' }
      ] },
      submit: {
        prompt: 'Write a short memo to Dana Whitfield (SOC manager) comparing the CVSS-only order with the VM-STD-04 order for the 40 findings. Name the top five under each method, explain the two biggest differences in terms of likelihood, exposure and asset criticality, and identify one finding where you think VM-STD-04 itself gets the priority wrong and what you would change in the standard.',
        minWords: 250,
        rubric: ['Lists the top five under both methods with finding IDs', 'Explains at least two differences using likelihood, exposure and criticality, not just "the score is different"', 'Cites specific values (KEV due dates, EPSS with date, CVSS version)', 'Challenges the standard on one finding with a concrete, testable change']
      }
    },
    {
      n: 2,
      title: 'Mitigation, controls and risk',
      summary: 'Work the vulnerability desk queue, and gather scanner, firewall-log and CVSS evidence for the exception on an unpatchable plant HMI.',
      learn: { html: `
<p>Yesterday you ranked the findings. Today you decide what to <em>do</em> about each one, and you meet the finding every manufacturer has: a critical, actively exploited vulnerability on a plant system that cannot be patched. Most of a vulnerability analyst's real work is not finding problems. It is getting them fixed, or making them safe, inside the rules of a business that has to keep running.</p>

<h4>Four ways to treat a vulnerability</h4>
<table>
<tr><th>Treatment</th><th>What it means</th><th>Does the vulnerability still exist?</th><th>Kestrel example</th></tr>
<tr><td>Remediation</td><td>Remove the flaw: apply the patch, upgrade, fix the code, change the setting.</td><td>No</td><td>Install the VPN vendor's fixed firmware (F-01).</td></tr>
<tr><td>Mitigation</td><td>Reduce likelihood or impact without removing the flaw.</td><td>Yes, but harder to reach or less damaging</td><td>Block the vulnerable URL path on the VPN until the firmware is installed.</td></tr>
<tr><td>Compensating control</td><td>A different control that meets the intent of the required one when the required one cannot be used.</td><td>Yes</td><td>The HMI cannot be patched, so the network allows only the jump hosts to reach it.</td></tr>
<tr><td>Risk acceptance</td><td>A named business owner formally accepts the remaining risk for a set period.</td><td>Yes</td><td>The plant manager signs an exception for KST-HMI-03 until the line is upgraded.</td></tr>
</table>
<p>The risk management vocabulary you learned for Security+ still applies: <strong>avoid</strong> (stop doing the risky thing, such as decommissioning an old FTP server), <strong>transfer</strong> (shift the financial impact, such as cyber insurance or a contract), <strong>mitigate</strong> (reduce it) and <strong>accept</strong> (live with it, on purpose and on paper). Remediation is the strongest form of mitigation because it removes the flaw.</p>
<div class="callout"><strong>Exam tip:</strong> A mitigation reduces risk while the flaw remains; a remediation removes the flaw. A compensating control is used when the normal control cannot be. If a question says "the vendor has not released a patch", the answer is almost never "apply the patch".</div>

<h4>Patch management</h4>
<p>NIST SP 800-40 Rev. 4 treats patching as routine preventive maintenance, not an emergency activity. A working patch process has six stages:</p>
<ol>
<li><strong>Identify:</strong> scanner findings, vendor advisories, KEV additions.</li>
<li><strong>Acquire:</strong> get the update from the vendor's official channel and verify its hash or signature.</li>
<li><strong>Test:</strong> install on a test or pilot group that looks like production. For Kestrel's ERP that means the staging ERP server; for laptops, a pilot ring of IT staff.</li>
<li><strong>Approve:</strong> through change management (below).</li>
<li><strong>Deploy:</strong> during the agreed window, with a back-out plan.</li>
<li><strong>Verify:</strong> rescan or check the version. A ticket is not closed because someone said "done". It is closed when the scanner or a version check proves the flaw is gone.</li>
</ol>
<p>Deployment rings make large patch runs safe: a pilot ring (IT), then early adopters, then broad deployment, with a pause between rings to catch problems. Workstation browser and Office updates at Kestrel go out through endpoint management in rings over five days.</p>
<p><strong>Virtual patching</strong> is a mitigation, not a patch: an IPS signature or WAF rule that blocks known exploit traffic for a flaw. It buys time on an internet-facing system, but it only stops the attack patterns the rule knows about.</p>
<p>Your scanner tells you which treatments are even possible. Greenbone-style scanners give every finding a <strong>solution type</strong>: VendorFix (a patch or upgrade exists), Mitigation (a configuration change reduces or removes the risk), Workaround (a temporary way around the flaw), NoneAvailable (no fix exists yet) and WillNotFix (the vendor has said it will never fix this version). Filter for the last two at the start of every cycle: they are the exceptions you will be writing. And at the verify stage, remember that installed is not the same as running: a staged firmware image or a pending reboot leaves the old code active, and only a rescan shows it.</p>

<h4>Configuration management</h4>
<p>About a quarter of yesterday's findings were not missing patches. They were settings: TLS 1.0 enabled, a print spooler running on a domain controller, a VNC server with no password, SMB signing not required. Those are fixed by configuration management.</p>
<ul>
<li><strong>Baselines:</strong> a documented secure configuration for each system type. Kestrel builds its baselines from the CIS Benchmarks; US government systems often use DISA STIGs.</li>
<li><strong>Hardening:</strong> disable unneeded services, ports and protocols; remove default accounts and credentials; enforce secure protocols.</li>
<li><strong>Drift detection:</strong> compare running systems with the baseline. A setting that comes back after you fix it (a recurring finding) usually means the baseline or the build image is wrong, not the server.</li>
<li><strong>Infrastructure as code:</strong> for the AWS portal, fix the template (for example, the Terraform or CloudFormation file), not the running instance, or the next deployment will bring the flaw back.</li>
</ul>

<h4>Change management and maintenance windows</h4>
<p>Every remediation is a change to production, and changes cause outages. Change management makes them deliberate. A change request (RFC) states what will change, why, the risk, the test results, the implementation steps, the <strong>back-out plan</strong>, and who verifies it. The Change Advisory Board (CAB) reviews it.</p>
<table>
<tr><th>Change type</th><th>When it is used</th><th>Kestrel approval</th></tr>
<tr><td>Standard</td><td>Pre-approved, low risk, repeatable, with a proven procedure</td><td>None per change. Monthly workstation patching and browser updates are standard changes.</td></tr>
<tr><td>Normal</td><td>Everything else that can wait for the next CAB</td><td>CAB meets Tuesdays at 10:00. Server changes run in the Saturday 22:00-02:00 window.</td></tr>
<tr><td>Emergency</td><td>Must happen before the next normal window to prevent serious harm</td><td>Emergency CAB (CISO, IT director, on-call service owner) can approve in hours. A post-implementation review within 5 business days is mandatory.</td></tr>
</table>
<p>A <strong>maintenance window</strong> is the agreed time when a system may be taken down. Kestrel's windows: servers Saturday 22:00-02:00 America/Chicago; domain controllers one at a time, never both in the same window; ERP only on the first Saturday of the month because order processing runs the rest of the time; plant systems only during planned plant shutdowns. Windows are a business promise. When a KEV due date lands before the next window, the choice is an emergency change or a documented exception, not a quiet delay.</p>

<h4>Remediation SLAs</h4>
<p>A service level agreement for remediation sets the maximum time between detection and verified fix for each priority. Kestrel uses P1 7 days (or the KEV due date if sooner), P2 30 days, P3 90 days, P4 180 days, counted from the scan date that first found the issue. The SLA is what makes vulnerability management measurable: on Wednesday you will report SLA compliance to IT leadership.</p>
<p>Two rules keep SLAs honest. First, the clock does not restart when a ticket is reassigned. Second, a finding with an approved exception is reported separately, not counted as on time.</p>

<h4>The policies behind the program</h4>
<p>SLAs, windows and exceptions are not the analyst's inventions. They come from <strong>governance, risk and compliance (GRC)</strong>: governance sets direction and accountability, risk management decides which risks are treated or accepted, and compliance proves that laws, contracts and internal policy are being followed. At Kestrel, GRC is written down in a short set of policies that every SOC analyst should recognize:</p>
<table>
<tr><th>Policy</th><th>What it governs</th></tr>
<tr><td>Acceptable use policy (AUP)</td><td>What staff may and may not do with company systems and data</td></tr>
<tr><td>Information security policy</td><td>The top-level policy: who owns security, and the standards (such as VM-STD-04) that sit under it</td></tr>
<tr><td>Business continuity (BC) and continuity of operations plan (COOP)</td><td>How essential functions, such as shipping and order entry, keep running during a disruption</td></tr>
<tr><td>Disaster recovery plan (DRP)</td><td>How IT systems and data are restored after a major outage, with recovery time and recovery point targets</td></tr>
<tr><td>Incident response (IR) policy</td><td>Who declares an incident, who may contain it, and who is notified (Week 13)</td></tr>
<tr><td>Software development life cycle (SDLC) policy</td><td>How in-house code is designed, tested and released securely, including code scanning before release</td></tr>
<tr><td>Change management policy</td><td>How production changes are requested, approved and reversed (the CAB above)</td></tr>
</table>

<h4>Inhibitors to remediation</h4>
<p>CySA+ expects you to name the reasons patches do not happen and what to do about each. At Kestrel, all of them are real.</p>
<table>
<tr><th>Inhibitor</th><th>What it looks like</th><th>What the analyst does</th></tr>
<tr><td>Memorandum of understanding (MOU)</td><td>An MOU with the system integrator says only the integrator may change plant HMI software.</td><td>Engage the other party early; request their remediation timeline in writing; mitigate in the meantime.</td></tr>
<tr><td>Service level agreement (SLA)</td><td>Kestrel promises a key customer 99.9 percent portal availability; a vendor contract says the managed VPN is patched only in the vendor's quarterly window.</td><td>Plan fixes inside the uptime budget; escalate contract terms that block security fixes.</td></tr>
<tr><td>Legacy systems</td><td>KST-HMI-03 runs an end-of-support runtime on an old embedded OS. No patches will ever come.</td><td>Isolate, compensate, plan replacement, and track the exception.</td></tr>
<tr><td>Proprietary systems</td><td>The HMI vendor certifies only its own image; installing EDR or patches voids support.</td><td>Use network-based controls and monitoring instead of host agents.</td></tr>
<tr><td>Business process interruption</td><td>Patching ERP stops order entry; patching the HMI stops Line 3.</td><td>Use maintenance windows and plant shutdowns; quantify downtime against risk.</td></tr>
<tr><td>Degrading functionality</td><td>The fix breaks something: disabling TLS 1.0 cuts off an old supplier's EDI system.</td><td>Test first; find the dependent party; set a dated plan for them to upgrade.</td></tr>
<tr><td>Organizational governance</td><td>Nobody owns the asset, or the person who owns the risk is not the person asked to fix it; CAB will not approve without a business sponsor.</td><td>Get an owner in the CMDB; route the decision to the right authority; escalate through the CISO.</td></tr>
</table>

<h4>Exceptions and risk acceptance</h4>
<p>An exception is a formal, time-limited decision not to meet the standard for one finding. It is not a way to make a red number go away. A defensible exception at Kestrel (standard VM-STD-06) contains:</p>
<ul>
<li>The finding, asset and priority.</li>
<li>Why remediation is not possible within the SLA (the specific inhibitor).</li>
<li>Each compensating control, what risk it reduces, and <strong>how it was verified</strong>.</li>
<li>The residual risk after the controls, in plain words.</li>
<li>The risk owner (the business owner of the asset) and the approver.</li>
<li>The remediation plan and date.</li>
<li>An <strong>expiry date</strong>. When it expires, the exception is reviewed again; nothing is accepted forever.</li>
</ul>
<p>The approver must have the authority to accept the risk for the business. A Tier 1 analyst cannot accept risk; neither can IT operations on behalf of the plant. The analyst writes the exception and verifies the controls; the business owner accepts the residual risk.</p>

<h4>Compensating controls for a plant HMI</h4>
<p>An HMI (human-machine interface) is the screen operators use to run a production line. It talks to PLCs (programmable logic controllers) that drive the pumps, presses and conveyors. In OT (operational technology) the priorities run availability and safety first. You cannot reboot an HMI mid-shift to test a patch, and the vendor may not support any change at all. NIST SP 800-82 Rev. 3 and ISA/IEC 62443 both build OT security on segmentation into zones with controlled conduits between them.</p>
<p>When the HMI cannot be patched, layer controls that reduce the likelihood of reaching and exploiting it, and the impact if it happens:</p>
<ul>
<li><strong>Segmentation and allowlisting:</strong> only the OT jump hosts may reach the HMI's management services. Remove any direct path from corporate or Plant 2 networks.</li>
<li><strong>Disable the vulnerable service</strong> when it is not in use, if the vendor supports it. A service that is off cannot be exploited.</li>
<li><strong>Strong access to the jump host:</strong> MFA at the VPN, named admin accounts, session recording.</li>
<li><strong>Monitoring:</strong> the OT boundary sensor alerts on any connection to the vulnerable port from a non-jump-host source. Monitoring is a detective control: it does not stop the attack, but it shortens the time to respond.</li>
<li><strong>Recovery:</strong> a tested backup of the HMI project and configuration, so a compromised HMI can be rebuilt quickly.</li>
<li><strong>Physical and media controls:</strong> locked cabinets and USB port blocking on the panel.</li>
</ul>
<p>Every control must be verified, not just listed. "Firewall rule 40 removed" is a claim. "A test connection from KST-ENG-WS-007 to 10.50.20.13 port 7740 on 2027-03-31 was blocked and logged by rule 99" is evidence.</p>
<p>CVSS can record the controls and the plant context too. F-10's vendor vector scores 9.3 in CVSS 4.0. Once only the OT jump hosts can reach tcp/7740, Kestrel scores the Modified Attack Vector as Adjacent, and the score drops a little. But the vendor scored the HMI on its own, with no impact on subsequent systems. Kestrel knows the HMI drives the PLCs of Line 3, where a malicious project could run the machines outside safe limits. CVSS 4.0 has a value for exactly that: Safety (S) on the Modified Subsequent System Integrity and Availability metrics (MSI, MSA). Add it and the CVSS-BTE score ends above the vendor's Base score. Both numbers belong in the exception: the controls lower the chance of exploitation, and the safety impact is why the residual risk still needs the plant manager's signature.</p>

<h4>Attack surface and exposure</h4>
<p>Many of the best mitigations are not about one finding at all. Removing a direct path into the OT network reduces the risk of every current and future HMI vulnerability. That is attack surface reduction: fewer reachable services, fewer exposed interfaces, fewer accounts. When you write remediation tickets, look for the single change that closes many doors.</p>

<h4>Working the tickets</h4>
<p>For every P1 and P2 finding, the analyst writes a remediation ticket for the owning team with: the finding and evidence, the priority and its reason (VM-STD-04 values), the fix-by date, the required action (vendor advisory or KEV <code>requiredAction</code>), the proposed change type, and how the fix will be verified. Then the analyst follows the ticket: a ticket with no owner and no date will still be open in six months.</p>
<p>Here is a ticket for one of yesterday's findings, written the way the owning team needs it:</p>
<pre class="data">VM-2027-0412   Priority P2 (VM-STD-04: L=4 KEV/Internal, I=4 High, R=16)
Finding:   F-33 Print spooler remote code execution by authenticated user
Asset:     KST-FS-01 (10.20.2.20), owner Server Operations (jsmith)
Evidence:  Credentialed scan 2027-03-28, spoolsv.exe version below the fixed build.
           KEV listed; KEV due date 2027-01-05 (already overdue). EPSS 0.90210 (2027-03-28).
Action:    Apply the vendor's cumulative update. If printing is not needed on this
           server, stop and disable the Print Spooler service (also clears the risk).
Fix by:    2027-04-27 (P2, 30 days from scan). Overdue KEV: target the 2027-04-03 window.
Change:    Normal, CAB 2027-03-30, window Saturday 2027-04-03 22:00-02:00
Back-out:  Uninstall update / re-enable service; snapshot taken before change.
Verify:    Rescan KST-FS-01 after the window; ticket closes only on a clean rescan.</pre>
<p>Notice what the ticket does not say: it does not just say "CVSS 8.8, patch it". It gives the owner the reason for the priority, the deadline, a choice between two fixes, the back-out plan, and how closure will be proven. Owners act faster on tickets they can execute without a meeting.</p>

<h4>Choosing the treatment</h4>
<p>For every P1 and P2 finding, ask these questions in order:</p>
<ol>
<li><strong>Can we remove it within the SLA?</strong> Patch, upgrade, fix the code, change the setting. If yes, ticket it.</li>
<li><strong>Do we need the vulnerable thing at all?</strong> A service nobody uses (print spooler on a domain controller, a forgotten FTP server) can be disabled or decommissioned. That is avoidance, and it is often the fastest fix.</li>
<li><strong>If not yet, what reduces the risk now?</strong> Block the path, disable the feature, add a WAF or IPS rule, tighten access, add monitoring. Those mitigations go into the same ticket with their own dates.</li>
<li><strong>If it cannot be fixed within the SLA at all,</strong> write an exception with verified compensating controls, an owner, and an expiry.</li>
<li><strong>Is there a broader fix?</strong> One firewall change, one baseline update, or one image rebuild may close dozens of findings and future ones.</li>
</ol>
<p>Record which treatment you chose and why. Auditors, insurers and the CIO will ask, and "we were busy" is not a treatment.</p>

<h4>Inherent risk, residual risk and risk appetite</h4>
<div class="lesson-video" data-video="w12d2-risk-appetite"></div>
<p><strong>Inherent risk</strong> is the risk before any controls: KST-HMI-03 with its vulnerable service open to every network. It is the baseline. <strong>Residual risk</strong> is what is left after the controls are in place, so a simple way to remember it is inherent risk minus what the controls take away. Comparing the two shows whether the controls were worth it. Residual risk is never zero; the question is whether it is low enough.</p>
<p>"Low enough" is set by leadership, not by the analyst, in three bands:</p>
<table>
<tr><th>Band</th><th>Meaning</th><th>At Kestrel</th></tr>
<tr><td>Risk appetite</td><td>The risk the organization is willing to take on to meet its goals</td><td>Low for anything that could stop production or expose customer data; higher for internal IT projects</td></tr>
<tr><td>Risk tolerance</td><td>Risk above the appetite that can still be accepted, with conditions</td><td>Accepted only with a signed, time-limited exception from the business owner and the CISO</td></tr>
<tr><td>Unacceptable risk</td><td>Risk the organization will not take on for any reason</td><td>Anything that could injure people on a production line; an internet-facing KEV flaw left open past its due date</td></tr>
</table>
<p>The analyst's job is to place each residual risk in a band. Inside the appetite: accept it and keep monitoring. Inside the tolerance: write the exception. Unacceptable: mitigate further or avoid it, and escalate if that cannot happen in time. A bank or a hospital sets a low appetite; a start-up chasing growth may set a high one, so the same finding can land in different bands at different companies.</p>
<p><strong>Residual risk in plain words.</strong> For KST-HMI-03, segmentation and monitoring lower the likelihood that an outside attacker reaches tcp/7740, but an attacker who compromises a jump host still can. That is the sentence the business owner must read before signing. Write residual risk in plain words: what could still happen, how it would be noticed, and what the impact would be. Do not hide it behind a score.</p>
<div class="callout"><strong>Exam tip:</strong> Expect scenario questions that describe an inhibitor without naming it ("the vendor's contract forbids changes", "the patch broke the label printers", "nobody will sign the change request"). Match the story to the inhibitor: MOU or SLA, degrading functionality, organizational governance. Then pick the action that keeps risk managed: compensate, document, set an expiry, escalate.</div>
<div class="callout"><strong>Analyst tip:</strong> When you find a firewall rule labeled "temporary", check its creation date. Temporary rules are among the most common unplanned paths into OT networks, and they are a remediation you can often make in one normal change.</div>
` },
      lab: {
        title: 'Vulnerability desk: the KST-HMI-03 exception and the ticket queue',
        intro: `<p>Tuesday 2027-03-30, 07:00 CDT. You are on the vulnerability desk. Two jobs today. First, the exception that covered F-10 on KST-HMI-03 (Plant 1, Line 3, 10.50.20.13) expired yesterday, and the Plant 1 manager and CISO Priya Natarajan want a renewal they can sign. Before anyone signs, gather the evidence: what the scanner says about the HMIs, who really reached the vulnerable service in March, and what the finding scores once Kestrel's controls and the plant's safety risk are counted. Second, nine tickets are waiting in the <strong>Vulnerability desk</strong> queue of the SOC Console. Each ticket links to the scan, search or calculator you need.</p>`,
        steps: [
          { text: 'Read the vendor advisory, the asset record and the OT boundary firewall policy below. Note which inhibitors from the lesson apply to F-10.', min: 4 },
          { text: 'Open the Vulnerability Scanner set for Week 12 and open the "Plant 1 HMIs: safe checks" scan. On its Vulnerabilities tab, open the project-transfer finding and read its solution type and solution (tasks 1 and 2).', min: 7 },
          { text: 'Open Kestrel Search from this lab and run the preloaded search over the March OT boundary firewall log. For each source, decide whether it has a business reason to reach tcp/7740 on KST-HMI-03, using the asset notes below (task 3). Note which rules you would delete.', min: 8 },
          { text: 'In the CVSS Calculator set "Week 12: scoring findings for Kestrel", do exercises X-03 and X-04 for F-10 (tasks 4 and 5).', min: 7 },
          { text: 'Open the SOC Console, choose the Vulnerability desk queue, and work KST-12101 to KST-12103: open each ticket\'s links, then set disposition, VM-STD-04 priority, technique and escalation, with an analyst note that cites your evidence.', min: 17 },
          { text: 'Work KST-12104 to KST-12106 the same way. For each, write down the deadline and the change type the fix needs.', min: 17 },
          { text: 'Work KST-12107 to KST-12109. Use the History tab (Compare) in the Scanner for the two tickets about rescans.', min: 16 },
          { text: 'Review the model answers and list the facts your F-10 exception request must contain for the Submit step.', min: 4 }
        ],
        console: 'w12-queue',
        search: { datasets: ['w12-kst-ot-fw-2027-03'], query: 'index=network sourcetype=kestrel:otfw dst_ip=10.50.20.13 dst_port=7740 action=allow | stats count AS sessions BY src_ip, rule | sort - sessions', earliest: '03/01/2027:00:00:00', latest: '03/31/2027:00:00:00' },
        tools: [
          { id: 'scanner', scenario: 'w12-kestrel', label: 'Vulnerability Scanner: Week 12 scans' },
          { id: 'cvss', scenario: 'w12-environmental', label: 'CVSS Calculator: scoring findings for Kestrel' }
        ],
        files: [
          { name: 'kst-ot-fw-2027-03.csv', path: 'data/labs/w12/kst-ot-fw-2027-03.csv', note: 'OT boundary firewall log, 2027-03-01 to 2027-03-30 (UTC), 1,254 sessions. index=network sourcetype=kestrel:otfw.' }
        ],
        data: `
<h4>Vendor advisory CVA-2026-014 (Corvane Automation, published 2026-07-28)</h4>
<pre class="data">Product:   ViewStation 6.x HMI runtime (all versions)
Issue:     The project-transfer service (tcp/7740) accepts project uploads without
           authentication. A crafted project file executes code as SYSTEM.
Status:    Exploitation observed in the wild. Listed in CISA KEV.
Fix:       ViewStation 8.2 or later. No fix will be released for 6.x
           (end of support 2025-12-31).
Upgrade:   ViewStation 8 requires panel hardware revision C and PLC firmware 4.x.</pre>
<h4>Asset record (CMDB)</h4>
<table>
<tr><th>Field</th><th>Value</th></tr>
<tr><td>Asset</td><td>KST-HMI-03, 10.50.20.13, Plant 1 Line 3 (pump housing machining), 38 percent of Plant 1 output</td></tr>
<tr><td>Criticality and owner</td><td>Critical; Plant 1 manager</td></tr>
<tr><td>Support</td><td>Brightline Controls (system integrator). MOU: only Brightline may change HMI software; installing agents voids support.</td></tr>
<tr><td>Planned remediation</td><td>Panel replacement and ViewStation 8.2 upgrade during the Plant 1 shutdown, completing 2027-06-18 (capital request approved)</td></tr>
</table>
<h4>OT boundary firewall policy (first match wins)</h4>
<table>
<tr><th>Rule</th><th>Source</th><th>Destination</th><th>Service</th><th>Action</th><th>Comment</th></tr>
<tr><td>10</td><td>10.60.0.0/16 (VPN pool)</td><td>10.50.0.5, 10.50.0.6</td><td>tcp/3389</td><td>allow</td><td>Remote engineers to jump hosts (MFA at VPN)</td></tr>
<tr><td>20</td><td>10.10.30.0/24 (Engineering)</td><td>10.50.0.5, 10.50.0.6</td><td>tcp/3389</td><td>allow</td><td>Engineers to jump hosts</td></tr>
<tr><td>30</td><td>10.50.0.5, 10.50.0.6</td><td>10.50.20.0/24 (HMIs)</td><td>tcp/5900, tcp/7740</td><td>allow</td><td>Jump hosts to HMIs</td></tr>
<tr><td>40</td><td>10.10.30.0/24 (Engineering)</td><td>10.50.20.0/24 (HMIs)</td><td>tcp/7740</td><td>allow</td><td>Temporary: Line 3 commissioning, created 2025-05-12</td></tr>
<tr><td>50</td><td>10.50.20.0/24 (HMIs)</td><td>10.50.10.0/24 (PLCs)</td><td>tcp/44818</td><td>allow</td><td>HMI to PLC (EtherNet/IP)</td></tr>
<tr><td>60</td><td>10.40.0.0/16 (Plant 2 users)</td><td>10.50.0.0/16 (OT)</td><td>any</td><td>allow</td><td>Acquisition migration, remove after cutover (cutover done 2026-11-30)</td></tr>
<tr><td>70</td><td>10.50.20.0/24 (HMIs)</td><td>10.20.3.15</td><td>udp/514</td><td>allow</td><td>HMI syslog to Splunk</td></tr>
<tr><td>99</td><td>any</td><td>any</td><td>any</td><td>deny, log</td><td>Default deny</td></tr>
</table>
<p>Asset notes: 10.50.0.5 and 10.50.0.6 = KST-OT-JMP-01 and KST-OT-JMP-02; 10.10.30.47 = KST-ENG-WS-027 and 10.10.30.52 = KST-ENG-WS-026 (the two Line 3 controls engineers); 10.40.0.0/16 = Plant 2 users. Brightline confirms no Plant 2 staff work on Plant 1 lines. VM-STD-06: a P2 exception on a Critical asset is approved by the asset owner and the CISO and lasts at most 90 days from approval, or until the planned remediation date if that is sooner. Change calendar: CAB Tuesday 2027-03-30 10:00; next server window Saturday 2027-04-03 22:00-02:00.</p>
`,
        tasks: [
          { q: 'In the Plant 1 HMI scan, what solution type does the scanner give the ViewStation project-transfer finding?', accept: ['WillNotFix', 'will not fix', 'willnotfix', 'will-not-fix', 'wont fix', 'won\'t fix'], hint: 'Open the finding and read the Solution type line in its Solution section.', explain: 'WillNotFix: the vendor has said it will not fix this version. Greenbone-style scanners use five solution types (VendorFix, Mitigation, Workaround, NoneAvailable, WillNotFix). The last two are the findings that end up in the exception track, so filtering for them early tells you which exceptions you will be writing this month.' },
          { q: 'How many of the four Plant 1 HMIs have the project-transfer finding?', accept: ['4', 'four', 'all four', 'all 4'], hint: 'On the HMI scan\'s Vulnerabilities tab, read the Count for the project-transfer finding.', explain: 'All four run ViewStation 6.4, so all four have the flaw, although only KST-HMI-03 was in Monday\'s list of 40. The exception and its compensating controls should cover the whole HMI zone, not one panel: the firewall change that protects KST-HMI-03 protects the others too.' },
          { q: 'Which source IP reached tcp/7740 on KST-HMI-03 in March with no business reason and should be handed to the SOC for investigation?', accept: ['10.40.12.88'], hint: 'Compare each src_ip in the search results with the asset notes.', explain: '10.40.12.88 is a Plant 2 address with no registered hostname, let in by rule 60 (Plant 2 to all of OT, left over from the acquisition). Add | search src_ip=10.40.12.88 | table _time, dst_port, rule and you will see VNC and project-transfer sessions after 02:00 UTC on 26 and 27 March (evening of the day before in Kansas City). Three sessions to an actively exploited project-upload service need an investigation ticket, not just a firewall change. The two engineering workstations (rule 40) have a business reason but bypass the jump hosts: delete rule 40 too.' },
          { q: 'Exercise X-03: what is F-10\'s CVSS 4.0 score with the compensating controls, the KEV evidence and the availability requirement set?', accept: ['8.7', '8.7 high', '8.7 (high)', 'high 8.7', '8.7 cvss-bte', '8.7 (cvss-bte)', 'cvss-bte 8.7', '8.7 high cvss-bte', '8.7 cvss-bte high'], hint: 'Base vector plus E:A, AR:H and MAV:A. Check the vector, then read the score.', explain: '8.7, labeled CVSS-BTE. Narrowing reachability to the OT administrative zone (MAV:A) lowers the 9.3 Base score a little; E:A changes nothing because Not Defined already assumes Attacked, and AR:H does not raise it further here. Compensating controls reduce likelihood; they do not make an unauthenticated code execution flaw on a Critical HMI a minor problem.' },
          { q: 'Exercise X-04: what is F-10\'s CVSS 4.0 score once the safety impact on subsequent systems is added?', accept: ['9.8', '9.8 critical', '9.8 (critical)', 'critical 9.8', '9.8 cvss-bte', '9.8 (cvss-bte)', 'cvss-bte 9.8', '9.8 critical cvss-bte', '9.8 cvss-bte critical'], hint: 'Same as X-03, plus MSI:S and MSA:S.', explain: '9.8, higher than the vendor\'s 9.3. The vendor scored the HMI alone (SC, SI, SA None). Kestrel knows the HMI drives Line 3, where a malicious project could make the PLCs run the machines outside safe limits: that is the Safety value of the Modified Subsequent System metrics. This is the number and the sentence the Plant 1 manager must read before signing: the controls lower the chance of exploitation, but if it happens the outcome could hurt people.' }
        ]
      },
      check: { questions: [
        { q: 'A vendor has not released a patch for an actively exploited flaw in an internet-facing appliance. Which action is a mitigation rather than a remediation?', options: ['Install the fixed firmware as soon as the vendor releases it', 'Replace the appliance with a model that is not affected', 'Block the vulnerable URL path with a WAF rule until a fix is available', 'Rescan the appliance each morning to confirm the finding is still present'], answer: 2, explain: 'A WAF rule (virtual patch) reduces likelihood while the flaw still exists, so it is a mitigation. Installing a fix or replacing the device removes the flaw. Rescanning is verification.' },
        { q: 'A plant HMI cannot be patched because the vendor ended support. The team restricts access to the HMI to two jump hosts that require MFA. What is this control called in the exception record?', options: ['Remediation', 'A compensating control', 'A risk transfer arrangement', 'A standard change'], answer: 1, explain: 'When the required control (patching) cannot be applied, a different control that meets its intent is a compensating control.' },
        { q: 'Kestrel\'s leadership states a low risk appetite for customer data. After encryption, MFA and monitoring are added to the customer portal database, some risk from unknown flaws remains. What is that remaining risk called, and what decides whether it is acceptable?', options: ['Inherent risk, decided by the CVSS base score', 'Residual risk, decided by the risk appetite set by leadership', 'Transferred risk, decided by the cyber insurer', 'Residual risk, decided by the analyst who verified the controls'], answer: 1, explain: 'Risk left after controls is residual risk. Whether it is acceptable depends on the appetite (and tolerance) that leadership has set; the analyst measures and documents it but does not accept it.' },
        { q: 'After compensating controls, the residual risk on an internal file server is above Kestrel\'s risk appetite but inside its risk tolerance. What happens next?', options: ['It is accepted and monitored with no further paperwork', 'A signed, time-limited exception from the owner and CISO', 'The server must be decommissioned, since the risk is too high', 'The risk is moved to the cyber insurer through a new policy'], answer: 1, explain: 'Inside the appetite, risk is accepted and monitored. Above the appetite but inside the tolerance, it can still be accepted, but only on conditions: a signed exception with an expiry. Only unacceptable risk forces further mitigation or avoidance.' },
        { q: 'Disabling TLS 1.0 on the public web server would cut off a long-time supplier whose EDI system cannot use TLS 1.2. Which inhibitor to remediation is this?', options: ['Organizational governance', 'Memorandum of understanding', 'Degrading functionality', 'Proprietary system'], answer: 2, explain: 'The fix breaks a function the business relies on. The right response is to test, identify the dependency, and set a dated plan for the supplier to upgrade.' },
        { q: 'An analyst asks the IT operations manager to sign a risk acceptance for an unpatchable plant HMI. Why is this the wrong approver?', options: ['Risk must be accepted by someone with authority over the business process and asset, such as the plant owner and the CISO', 'IT operations managers cannot use the ticketing system\'s approval step, so their signature would not be recorded on the exception', 'Only external auditors can accept risk, so the analyst should send it to the audit firm', 'Risk acceptance never requires a signature, so asking for one only delays the exception'], answer: 0, explain: 'The person who owns the business impact must accept the risk. IT operations can implement controls but cannot accept risk on behalf of the plant.' },
        { q: 'A KEV due date falls two days before the next approved server maintenance window. The service is internet-facing. What should the analyst recommend FIRST?', options: ['Wait for the normal window; two days late do not matter much', 'Close the finding as a false positive', 'Raise the CVSS score so it is noticed', 'Request an emergency change through the emergency CAB'], answer: 3, explain: 'When the normal process cannot meet a deadline for an actively exploited, exposed system, use the emergency change process. Any delay should be a documented exception, not silence.' },
        { q: 'Which element is REQUIRED for a defensible vulnerability exception?', options: ['A promise that the finding will never be exploited', 'An expiry date after which the exception is reviewed', 'A higher CVSS score', 'Removal of the asset from the scanner'], answer: 1, explain: 'Exceptions must be time-limited. At expiry the risk, controls and plan are reviewed again. Removing an asset from scanning hides the risk rather than managing it.' },
        { q: 'A contract says only the system integrator may change software on the plant HMIs. Which inhibitor is this?', options: ['Memorandum of understanding (MOU) or contractual agreement', 'Business process interruption, because changes stop the line', 'Legacy system, because the HMI software is out of support', 'Degrading functionality, because a change could break the HMI'], answer: 0, explain: 'A documented agreement between parties limits who can make changes. Engage the integrator early and get their plan in writing.' },
        { q: 'The same "TLS 1.0 enabled" finding reappears on three new web servers built this month, after it was fixed on the old ones. What is the MOST likely root cause?', options: ['The scanner is faulty and reports old results', 'Attackers re-enabled TLS 1.0 on each new server', 'The build image or baseline still enables TLS 1.0', 'TLS 1.0 cannot be disabled on new web servers'], answer: 2, explain: 'A recurring configuration finding on new builds points to the source image, template or baseline. Fix it there, or every new server will repeat the flaw.' },
        { q: 'Which change type is MOST appropriate for monthly browser updates pushed to workstations through endpoint management with a tested, repeatable procedure?', options: ['Emergency', 'Standard', 'Normal', 'No change control at all'], answer: 1, explain: 'Pre-approved, low-risk, repeatable changes with a proven procedure are standard changes. They still follow the procedure; they just do not go to CAB each time.' },
        { q: 'After IT reports a patch is "done", what should happen before the remediation ticket is closed?', options: ['Close it immediately; the owner said it is done', 'Lower the finding priority', 'Ask the vendor to confirm', 'Verify the fix with a rescan or version check'], answer: 3, explain: 'Verification is the last stage of the patch process. A rescan or version check proves the flaw is gone and protects your metrics from false closures.' }
      ] },
      submit: {
        prompt: 'Write the exception request for F-10 on KST-HMI-03 as you would submit it to the Plant 1 manager and CISO Priya Natarajan. Include the reason remediation is not possible (name the inhibitors), at least four compensating controls with how each will be verified, the residual risk in plain words, the expiry date and why, and the separate actions for rule 60 and for the source you identified in task 3.',
        minWords: 250,
        rubric: ['States why remediation is impossible and names the specific inhibitors (legacy, proprietary, MOU, business process)', 'Lists at least four compensating controls, each with a concrete verification step', 'States residual risk honestly and gives the correct expiry date with reasoning', 'Separates the exception from the rule 60 removal and the 10.40.12.88 investigation']
      }
    },
    {
      n: 3,
      title: 'Vulnerability reporting and communication',
      summary: 'Build a 5-panel VM dashboard and a monthly report for IT leadership.',
      learn: { html: `
<p>A vulnerability program that cannot show its results does not get budget, staff or cooperation. On Wednesday 2027-03-31 the quarter closes, and Dana Whitfield needs the first-quarter vulnerability report for IT leadership. Today you learn which numbers matter, how to calculate them so nobody can argue with them, and how to say the same thing to an engineer and to a CIO.</p>

<h4>Who reads vulnerability reports</h4>
<table>
<tr><th>Audience</th><th>What they need</th><th>Format</th></tr>
<tr><td>System owners and IT teams</td><td>Which findings are theirs, the fix, the deadline, what is overdue</td><td>Ticket queues, per-team lists, technical detail (hosts, versions, CVEs)</td></tr>
<tr><td>SOC and security engineering</td><td>Exposure to active threats: open KEV findings, internet-facing criticals, new zero-days</td><td>Operational dashboard, daily or weekly</td></tr>
<tr><td>IT leadership (CIO, IT director)</td><td>Is remediation keeping up? Which teams need help? What decisions are needed?</td><td>Monthly report with trends and a short action plan</td></tr>
<tr><td>Executives and the board</td><td>Is the business risk going up or down, and are we within appetite?</td><td>One page or a few slides: trend, top risks, asks</td></tr>
<tr><td>Auditors, insurers, customers</td><td>Evidence that policy is followed: SLAs, exceptions with approvals, scan coverage</td><td>Compliance reports with dates and sign-offs</td></tr>
</table>
<p>The same data serves all of them; what changes is the level of detail and the question answered. An engineer wants "KST-FS-01 needs the March cumulative update by 2027-04-27". A CIO wants "64 percent of fixes met their deadline this quarter; the Network team needs a second maintenance window to catch up".</p>

<h4>The core metrics</h4>
<p>Define every metric in writing before you report it. Two analysts computing "SLA compliance" two different ways will produce two numbers, and leadership will trust neither.</p>
<table>
<tr><th>Metric</th><th>Definition used at Kestrel</th><th>What it tells you</th></tr>
<tr><td>Mean time to remediate (MTTR)</td><td>Average of (closed date - opened date) in days, for tickets closed in the period, by priority</td><td>How fast fixes happen. Report by priority; one blended MTTR hides slow criticals behind fast lows.</td></tr>
<tr><td>SLA compliance</td><td>Tickets closed in the period within their SLA / all tickets closed in the period, as a percent</td><td>Whether the process meets its own promise</td></tr>
<tr><td>Open past SLA (overdue)</td><td>Open tickets whose age is greater than their SLA days on the report date. Approved exceptions are counted separately.</td><td>The current backlog of broken promises; the number owners feel</td></tr>
<tr><td>Aging</td><td>Open tickets grouped by age: 0-30, 31-60, 61-90, more than 90 days</td><td>Whether old problems are being cleared or just piling up</td></tr>
<tr><td>Recurrence</td><td>A finding re-detected on the same asset after its ticket was closed. Rate = recurrences / tickets in the period.</td><td>Fixes that did not stick: bad images, drift, or false closures</td></tr>
<tr><td>Exceptions</td><td>Active exceptions, and those expiring in the next 30 days</td><td>Accepted risk; expiring ones need decisions</td></tr>
<tr><td>KEV exposure</td><td>Open findings on KEV, and KEV findings past their due date</td><td>Exposure to vulnerabilities attackers are using right now</td></tr>
<tr><td>Scan coverage</td><td>Assets scanned (with credentials) in the last 7 days / assets in the CMDB</td><td>Whether the other numbers can be trusted. 98 percent compliance on half the estate is not 98 percent.</td></tr>
</table>
<p>Some practical rules:</p>
<ul>
<li><strong>Mean versus median.</strong> One ticket open for 300 days drags the mean far above the typical case. Report the mean because it is the standard term (MTTR), but look at the median too and mention it when they differ widely.</li>
<li><strong>Count closures in the period they closed.</strong> SLA compliance for Q1 uses tickets closed in Q1, whenever they were opened.</li>
<li><strong>State the as-of date.</strong> Ages and overdue counts change every day. "As of 2027-03-31" belongs on every panel.</li>
<li><strong>Total open findings is a vanity number.</strong> It goes up when you add scan coverage, which is good news reported as bad news. Prefer rates, risk-weighted counts and trends.</li>
</ul>
<div class="callout"><strong>Exam tip:</strong> CySA+ uses the terms key performance indicator (KPI), service level objective (SLO), trend, "top 10" and "critical vulnerabilities and zero-days" in vulnerability reporting. A KPI measures how well the process performs (MTTR, SLA compliance). An SLO is the target the KPI is measured against (for example, 90 percent of P1s fixed within 7 days). The three service terms nest: the <strong>SLA</strong> is the formal promise (P1s fixed in 7 days), each <strong>SLO</strong> is a measurable target inside it, and the <strong>SLI</strong> (service level indicator) is the raw measurement that shows whether the target was met (the actual percent of P1s closed within 7 days this quarter).</div>

<h4>Calculating the numbers</h4>
<p>Kestrel's remediation tickets export from the ticketing system with ticket, asset, owner team, finding, priority, opened, closed, status and recurrence. In Kestrel Search the export is the lookup <code>kestrel_vm_tickets_2027q1</code>, and every metric is a few <code>eval</code> lines on top of it. The dates are text in YYYY-MM-DD form: <code>strptime()</code> turns them into epoch seconds so you can subtract them, and dividing by 86,400 gives days.</p>
<pre class="data">| inputlookup kestrel_vm_tickets_2027q1
| where status="Closed" AND closed&gt;="2027-01-01" AND closed&lt;="2027-03-31"
| eval days=round((strptime(closed,"%Y-%m-%d")-strptime(opened,"%Y-%m-%d"))/86400,0)
| eval sla=case(priority="P1",7, priority="P2",30, priority="P3",90, priority="P4",180)
| eval met=if(days&lt;=sla,1,0)
| stats count AS closed_tickets, sum(met) AS on_time, avg(days) AS mttr_days BY priority
| eval sla_pct=round(100*on_time/closed_tickets,1), mttr_days=round(mttr_days,1)</pre>
<p>YYYY-MM-DD text also compares correctly as a string, which is why the <code>where</code> line works. For open tickets, age is the report date minus the opened date, <code>eval age=round((strptime("2027-03-31","%Y-%m-%d")-strptime(opened,"%Y-%m-%d"))/86400,0)</code>, and overdue is <code>where age&gt;sla</code>. Aging buckets are one more <code>case()</code>: <code>eval bucket=case(age&lt;=30,"0-30", age&lt;=60,"31-60", age&lt;=90,"61-90", true(),"over 90")</code>.</p>
<p><strong>Trends need a time field.</strong> A lookup has no <code>_time</code>, so <code>timechart</code> has nothing to bucket. Give it one from the date you want to trend on: <code>eval _time=strptime(closed,"%Y-%m-%d") | timechart span=1mon count AS closed, sum(met) AS on_time</code> shows closures and on-time closures per month, and the Visualization tab draws it as a line chart.</p>
<p><strong>Saved searches are the dashboard.</strong> Save each panel's search under a clear name ("VM panel 2: SLA compliance"). Next month you rerun the same searches on the new export instead of rebuilding the numbers, the method is written down for anyone who questions a number, and a scheduled copy of the same search is how a production SIEM keeps a dashboard current. A hand-built spreadsheet does none of that.</p>

<h4>Designing a dashboard</h4>
<p>A dashboard is a set of panels, each answering one question for one audience. Design it on paper before touching a tool. For each panel, write a spec:</p>
<table>
<tr><th>Spec field</th><th>Example</th></tr>
<tr><td>Question</td><td>Are we meeting remediation deadlines?</td></tr>
<tr><td>Metric and formula</td><td>SLA compliance = closed within SLA / closed in period</td></tr>
<tr><td>Visualization</td><td>Single value with quarter-over-quarter trend; bar by priority</td></tr>
<tr><td>Threshold</td><td>Green 90 percent or more, amber 75-89, red below 75</td></tr>
<tr><td>Audience and refresh</td><td>IT leadership, monthly; SOC, weekly</td></tr>
<tr><td>Data source</td><td>Ticketing export, joined to CMDB owner team</td></tr>
<tr><td>Drill-down</td><td>Click a bar to see the overdue tickets for that priority</td></tr>
</table>
<p>Good dashboard habits:</p>
<ul>
<li><strong>Trends over snapshots.</strong> "64 percent this quarter" means little without last quarter.</li>
<li><strong>Few panels.</strong> Five well-chosen panels beat twenty. If a panel does not lead to a decision or an action, remove it.</li>
<li><strong>Name the owner.</strong> Overdue by team turns a number into a conversation.</li>
<li><strong>Show the data date and coverage</strong> on the dashboard itself.</li>
<li><strong>Do not color by CVSS alone.</strong> Use your priority bands, which already include KEV, EPSS and asset context.</li>
</ul>

<h4>Kestrel's five-panel VM dashboard</h4>
<table>
<tr><th>Panel</th><th>Question</th><th>Main audience</th></tr>
<tr><td>1. Open findings by priority and age</td><td>How big and how old is the backlog?</td><td>IT leadership, owners</td></tr>
<tr><td>2. SLA compliance by priority, quarterly trend</td><td>Are we meeting deadlines, and is it improving?</td><td>CIO</td></tr>
<tr><td>3. MTTR by priority</td><td>How long do fixes actually take?</td><td>IT director, owners</td></tr>
<tr><td>4. Overdue by owner team, plus oldest open P1</td><td>Where is the backlog stuck?</td><td>CIO, team leads</td></tr>
<tr><td>5. Exceptions, KEV exposure and recurrences</td><td>What risk have we accepted, what is being exploited, and which fixes did not stick?</td><td>CISO, auditors</td></tr>
</table>

<h4>Worked example: six tickets</h4>
<p>Here is the method on a small sample, as of 2026-12-31, for a quarter running 2026-10-01 to 2026-12-31:</p>
<table>
<tr><th>Ticket</th><th>Priority</th><th>Opened</th><th>Closed</th><th>Days</th><th>SLA</th><th>Met?</th></tr>
<tr><td>A</td><td>P1</td><td>2026-10-04</td><td>2026-10-09</td><td>5</td><td>7</td><td>Yes</td></tr>
<tr><td>B</td><td>P1</td><td>2026-11-01</td><td>2026-11-12</td><td>11</td><td>7</td><td>No</td></tr>
<tr><td>C</td><td>P2</td><td>2026-09-20</td><td>2026-10-15</td><td>25</td><td>30</td><td>Yes</td></tr>
<tr><td>D</td><td>P2</td><td>2026-10-18</td><td>2026-12-01</td><td>44</td><td>30</td><td>No</td></tr>
<tr><td>E</td><td>P3</td><td>2026-11-08</td><td>-</td><td>open, age 53</td><td>90</td><td>Not overdue</td></tr>
<tr><td>F</td><td>P2</td><td>2026-11-15</td><td>-</td><td>open, age 46</td><td>30</td><td>Overdue</td></tr>
</table>
<ul>
<li>Closed in the quarter: A, B, C, D = 4 (C counts even though it opened in September).</li>
<li>SLA compliance: A and C met their SLA, so 2 of 4 = 50 percent.</li>
<li>MTTR for P2 closed in the quarter: (25 + 44) / 2 = 34.5 days.</li>
<li>Open past SLA on 2026-12-31: F only (46 days against 30). E is old but still inside 90 days.</li>
</ul>
<p>Notice how each number answers a different question. MTTR alone would hide that half the fixes were late; SLA compliance alone would hide that one open P2 is already overdue. The dashboard needs both, plus the backlog.</p>

<h4>What goes into a vulnerability report</h4>
<p>Whatever the audience, a vulnerability report draws on the same fields for each finding: the <strong>vulnerability</strong> (name, CVE where there is one, source of the detection), the <strong>affected hosts</strong>, the <strong>risk score</strong> or priority with its inputs, the <strong>mitigation</strong> or remediation and its status, <strong>recurrence</strong> history, and the resulting <strong>prioritization</strong>. Compliance reports add proof that policy was followed: scan dates, SLA results, exception approvals and expiry dates. A report missing any of these leaves the reader to guess, and readers who guess usually guess wrong.</p>

<h4>Out-of-cycle communication</h4>
<p>Monthly reports are too slow for some news. Kestrel's SOC sends a short <strong>vulnerability flash</strong> within one business day when any of these happens: a CVE affecting a Kestrel internet-facing asset is added to KEV; a vendor announces an actively exploited zero-day in a product Kestrel runs; or an overdue KEV finding passes 30 days late. The flash goes to the CISO, the CIO, IT operations and the owning team, and fits on one screen:</p>
<pre class="data">VULNERABILITY FLASH  2027-03-12  (SOC, Dana Whitfield)
What:     Pre-authentication command injection in the SSL VPN portal, added to CISA KEV today.
Kestrel:  KST-VPN-01 runs an affected version. Every remote employee uses it.
Risk:     Attackers are exploiting this now. Successful exploitation = access to the internal network.
Doing:    Vendor fix scheduled as an emergency change; URL-path block applied as a temporary mitigation.
Deadline: KEV due date 2027-04-02.
Need:     Approval for a 30-minute VPN outage after 20:00 on a weeknight.</pre>
<p>Notice the structure: what happened, whether it affects us, why it matters in business terms, what is already being done, the deadline, and the one thing the reader must do. That is the same shape as a good executive summary.</p>

<h4>Attack surface management</h4>
<p>Every metric above depends on knowing what you own. Attack surface management (ASM) is the continuous discovery and monitoring of the assets an attacker could reach, especially from the internet (external attack surface management, EASM). It looks from the outside in, the way an attacker does:</p>
<ul>
<li><strong>Discovery:</strong> DNS records and subdomains under <code>kestrelmfg.example</code>, certificate transparency logs (every public TLS certificate issued for your domains), IP ranges registered to you, and cloud account inventories (every public IP and load balancer in AWS account 111122223333).</li>
<li><strong>Shadow IT:</strong> a marketing microsite on a hosting service nobody in IT knows about, or a test server a contractor left open. These never appear in the scanner because they are not in the CMDB.</li>
<li><strong>Change detection:</strong> a new open port or a new subdomain appearing on the internet should create a ticket, the same way a scan finding does.</li>
<li><strong>Reduction:</strong> the best ASM outcome is a smaller attack surface: decommission what is unused, put management interfaces behind the VPN, remove forgotten DNS records.</li>
</ul>
<p>ASM feeds the asset inventory, which feeds scan coverage, which feeds every other metric. Report "new internet-facing assets discovered" and "unknown assets brought under management" as program metrics. An asset you do not know about has an MTTR of infinity.</p>

<h4>The risk register and risk monitoring</h4>
<p>Findings live in the scanner and tickets live in the ticketing system, but leadership manages <em>risks</em>, and those live in the <strong>risk register</strong>: one row per risk, kept by the GRC (governance, risk and compliance) team and reviewed by the CISO. Kestrel's register has these columns:</p>
<table>
<tr><th>Column</th><th>Example: the Plant 1 HMIs</th></tr>
<tr><td>Risk</td><td>An unpatchable HMI flaw lets an attacker change Line 3 settings</td></tr>
<tr><td>Owner</td><td>Plant 1 manager</td></tr>
<tr><td>Inherent rating</td><td>High: reachable from any network, safety impact</td></tr>
<tr><td>Response and controls</td><td>Mitigate: segmentation, jump hosts, monitoring; signed exception</td></tr>
<tr><td>Residual rating</td><td>Medium: outside appetite, inside tolerance</td></tr>
<tr><td>Next review</td><td>2027-06-30, or sooner if a trigger fires</td></tr>
</table>
<p><strong>Risk monitoring</strong> watches for anything that changes a row: threat intelligence showing the flaw is now exploited, a new law or regulation, an incident or near miss that proves a control weaker than thought, or an expiring exception. <strong>Risk evaluation</strong> is the re-rating that follows: how likely is it now, how bad would it be, and is the residual risk still within appetite? A rating is a snapshot, not a fact. The "top risks" in the monthly report come straight from the register.</p>
<p><strong>Third-party and supply chain risk</strong> goes in the same register. Every vendor with remote access, every SaaS application holding Kestrel data and every software update Kestrel installs is a risk Kestrel does not fully control. Before signing, procurement checks the vendor against Kestrel's minimum bar (security questionnaire, SOC 2 report, breach history, where the data is stored). The contract sets breach-notification times and a right to audit, and the vendor is reassessed every year. A contract or cyber insurance transfers part of the cost, not the risk: if the ERP vendor is breached, Kestrel's data is still exposed. Keep the evidence. An organization that can show it assessed and monitored a vendor stands far better with auditors and regulators than one that cannot.</p>

<h4>The monthly report and action plans</h4>
<p>Kestrel's monthly vulnerability report to IT leadership has five parts:</p>
<ol>
<li><strong>Executive summary</strong> (three to five sentences): the trend, the biggest risk, and the decision needed.</li>
<li><strong>Key metrics</strong> with the previous period for comparison.</li>
<li><strong>Top risks:</strong> the top 10 open findings by priority, overdue KEV findings, and any new zero-day affecting Kestrel.</li>
<li><strong>Exceptions:</strong> active, new and expiring, each with owner and expiry.</li>
<li><strong>Action plan:</strong> each action with an owner, a date, and the resource or decision it needs.</li>
</ol>
<p>Action plans in vulnerability reporting usually fall into a few types, and CySA+ expects you to recognize them: <strong>patching</strong> (add a second server window), <strong>configuration management</strong> (fix the build image that keeps re-enabling TLS 1.0), <strong>compensating controls</strong> (segment the HMIs until replacement), <strong>awareness, education and training</strong> (teach app developers about file upload validation), and <strong>changing business requirements</strong> (renegotiate the vendor contract that blocks patching). A good action names the root cause, not just the symptom.</p>

<h4>Writing for an executive</h4>
<p>Lead with the conclusion. Use business words ("the VPN every remote employee uses" rather than "CVSS 9.8 pre-auth RCE on KST-VPN-01"). Give a trend and a target ("64 percent on time, target 90"), ask for one decision, and deliver bad news before an auditor or an attacker does.</p>
<h4>Choosing the right visualization</h4>
<table>
<tr><th>Data</th><th>Good choice</th><th>Avoid</th></tr>
<tr><td>One headline number with a target</td><td>Single value with a colored threshold and the previous period beside it</td><td>A gauge with no target marked</td></tr>
<tr><td>Change over time (SLA compliance by quarter, open P1 count by week)</td><td>Line chart</td><td>Pie charts, which cannot show time</td></tr>
<tr><td>Comparison across teams or priorities</td><td>Horizontal bar chart, sorted</td><td>3D bars, unsorted categories</td></tr>
<tr><td>Backlog by priority and age</td><td>Stacked bar or a small table with counts in each cell</td><td>A heat map with no numbers in it</td></tr>
<tr><td>Short list that needs action (oldest P1s, expiring exceptions)</td><td>Table with owner and due date</td><td>A chart; people need the names</td></tr>
</table>

<h4>Common reporting mistakes</h4>
<ul>
<li><strong>Changing a definition mid-year</strong> without restating earlier periods. The trend line becomes meaningless.</li>
<li><strong>Counting exceptions as on time.</strong> It flatters the number and hides accepted risk. Report them in their own panel.</li>
<li><strong>Closing on the owner's word.</strong> If tickets close without a rescan, MTTR looks great and recurrence quietly climbs.</li>
<li><strong>Reporting percentages of tiny groups</strong> without the count. "P1 compliance 75 percent" means something different for 4 tickets than for 400.</li>
<li><strong>Blaming teams in public.</strong> Show overdue by team to find where help is needed. Teams that feel ambushed stop sharing data.</li>
</ul>
<div class="callout"><strong>Analyst tip:</strong> Before you send a metric to leadership, recompute it from the raw data a second way (a second search written differently, or by hand for a sample). The first time a CIO finds a wrong number in your report is the last time they trust the report.</div>
` },
      lab: {
        title: 'Q1 2027 metrics for the five-panel VM dashboard',
        intro: `<p>The quarter ends today, Wednesday 2027-03-31. Every vulnerability remediation ticket opened since October 2026 (72 tickets) is loaded in Kestrel Search as the lookup <code>kestrel_vm_tickets_2027q1</code> with the fields ticket, asset, owner_team, title, priority, opened, closed, status (Open, Closed or Exception) and recurrence (Y or N). Build each dashboard panel as a search, save it, and answer the tasks from your results. Use these definitions exactly:</p>
<ul>
<li>SLA days: P1 7, P2 30, P3 90, P4 180. Days to remediate = closed - opened.</li>
<li>Closed in Q1 2027 = closed date from 2027-01-01 to 2027-03-31. A closed ticket met SLA if days to remediate is less than or equal to its SLA days.</li>
<li>Open = status Open. Exceptions are counted separately and are never overdue.</li>
<li>Age of an open ticket = 2027-03-31 - opened. Overdue = age greater than SLA days.</li>
<li>Recurrence = Y means the finding came back on that asset after an earlier ticket was closed.</li>
</ul>`,
        steps: [
          { text: 'Open Kestrel Search from this lab and run the preloaded search to see the ticket counts by status and priority. Add the days, sla and met evals from the lesson and check three rows by hand.', min: 7 },
          { text: 'Panel 2: filter to tickets closed in Q1 and compute SLA compliance overall and by priority (tasks 1 to 3). Save the search as "VM panel 2: SLA compliance".', min: 8 },
          { text: 'Panel 3: compute MTTR by priority for tickets closed in Q1, with the median beside the mean (task 4). Save it as "VM panel 3: MTTR".', min: 5 },
          { text: 'Panel 1: compute the age of every open ticket, bucket the ages with case() into 0-30, 31-60, 61-90 and over 90, and find the oldest open P1 (tasks 5, 6 and 9). Save it as "VM panel 1: backlog and aging".', min: 9 },
          { text: 'Panel 4: count overdue open tickets by owner team (tasks 7 and 8). Save it as "VM panel 4: overdue by team".', min: 6 },
          { text: 'Trend: set _time from the closed date with strptime() and run a monthly timechart of tickets closed and tickets on time. Show it on the Visualization tab as a line chart and answer task 10.', min: 6 },
          { text: 'Panel 5: count recurrences and list the exceptions (task 11). Save it as "VM panel 5: exceptions and recurrence".', min: 4 },
          { text: 'Write a one-line spec for each of the five panels: question, metric, visualization, threshold, audience, and the name of the saved search that feeds it. You will use the specs on Thursday.', min: 8 }
        ],
        search: { datasets: ['w12-kestrel-vm-tickets-2027q1'], query: '| inputlookup kestrel_vm_tickets_2027q1 | stats count BY status, priority' },
        files: [
          { name: 'kestrel-vm-tickets-2027q1.csv', path: 'data/labs/w12/kestrel-vm-tickets-2027q1.csv', note: 'The 72 remediation tickets, export of 2027-03-31. Lookup kestrel_vm_tickets_2027q1 in Kestrel Search.' }
        ],
        tasks: [
          { q: 'How many tickets were closed in Q1 2027 (2027-01-01 to 2027-03-31)?', accept: ['34', 'thirty-four', 'thirty four'], hint: 'where status="Closed" AND closed>="2027-01-01" AND closed<="2027-03-31" | stats count', explain: '34 tickets have a closed date in Q1, including tickets opened in Q4 2026. Closures are counted in the period they closed.' },
          { q: 'What was SLA compliance for tickets closed in Q1 2027? (whole percent)', accept: ['71', '71%', '71 %', '71 percent', '70.6', '70.6%', '70.59', '70.59%'], hint: 'stats count AS closed_tickets, sum(met) AS on_time, then eval the percentage.', explain: '24 of 34 tickets closed in Q1 met their SLA: 70.6 percent, reported as 71 percent. Against a 90 percent target, that is red on the dashboard.' },
          { q: 'What was SLA compliance for P1 tickets closed in Q1 2027? (whole percent)', accept: ['67', '67%', '67 %', '67 percent', '66.7', '66.7%', '66.67', '66.67%', '2/3', '2 of 3'], hint: 'Add BY priority to your stats.', explain: 'VM-1044 took 3 days and VM-1045 took 6, both on time. VM-1056 took 9 days, over the 7-day SLA. 2 of 3 = 67 percent. With only three tickets, say so next to the percentage: small numbers swing wildly.' },
          { q: 'What was the mean time to remediate for P2 tickets closed in Q1 2027? (whole days)', accept: ['26', '26 days', '25.9', '25.88', '25.9 days'], hint: 'stats avg(days) AS mttr, median(days) AS median BY priority', explain: '16 P2 tickets closed in Q1, totaling 414 days: a mean of 25.9, reported as 26 days, with a median of 24. That is inside the 30-day SLA on average, yet five individual P2s still missed it, which is why you report SLA compliance alongside MTTR.' },
          { q: 'Which open P1 ticket is the oldest? (ticket ID)', accept: ['VM-1025', 'VM1025', 'VM 1025'], hint: 'where status="Open" AND priority="P1" | sort opened', explain: 'VM-1025, the KEV-listed mail server SSRF on KST-EXCH-HYB-01, opened 2026-12-06. It is the single most important line in the CIO report, and it is the SLA breach you escalated in yesterday\'s queue.' },
          { q: 'How many days old is that ticket on 2027-03-31?', accept: ['115', '115 days'], hint: 'eval age=round((strptime("2027-03-31","%Y-%m-%d")-strptime(opened,"%Y-%m-%d"))/86400,0)', explain: '2026-12-06 to 2027-03-31 is 115 days, against a 7-day SLA: 108 days overdue.' },
          { q: 'How many open tickets are past their SLA on 2027-03-31 (exceptions excluded)?', accept: ['3', 'three'], hint: 'where status="Open" AND age>sla | stats count', explain: 'VM-1025 (P1, 115 days), VM-1064 (P1, 17 days) and VM-1033 (P3, 101 days) are overdue. The two Plant OT exceptions are not counted as overdue; they appear on panel 5 instead.' },
          { q: 'Which owner team has the most overdue open tickets?', accept: ['Server Ops', 'server operations', 'serverops'], hint: 'stats count BY owner_team on the overdue tickets.', explain: 'Server Ops owns two of the three overdue tickets, both P1s on Critical or internet-facing servers. That is the case for a second server patch window in the action plan.' },
          { q: 'How many open tickets are more than 90 days old?', accept: ['5', 'five'], hint: 'Your aging buckets: the "over 90" count.', explain: 'VM-1007 (164 days), VM-1025 (115), VM-1027 (108), VM-1033 (101) and VM-1034 (101). Only two of them are overdue; the P4s still have time under a 180-day SLA.' },
          { q: 'In your monthly timechart, which month of Q1 2027 had the lowest SLA compliance for tickets closed that month?', accept: ['February', 'Feb', '2027-02', 'february 2027', 'feb 2027', '02/2027', '2/2027'], hint: 'where status="Closed" | eval _time=strptime(closed,"%Y-%m-%d") | timechart span=1mon count AS closed, sum(met) AS on_time, then eval the percentage.', explain: 'February: 6 of 9 closures on time (66.7 percent), against 71.4 percent in January and 72.7 percent in March. The quarter number (71 percent) hides a dip and only a partial recovery. A trend line on panel 2 shows the CIO that the problem is persistent, not one bad month.' },
          { q: 'How many tickets in the export are recurrences?', accept: ['8', 'eight'], hint: 'search recurrence="Y" | stats count', explain: 'Eight tickets are recurrences: findings that came back after being closed. That is about 11 percent of all tickets and points to build images and baselines, not just patching.' }
        ]
      },
      check: { questions: [
        { q: 'A SOC manager wants to show IT leadership whether remediation is keeping its promises. Which metric BEST answers that question?', options: ['Total number of open vulnerabilities at the end of the period', 'Number of scans run per week across all scanner engines', 'Average CVSS score of all findings closed in the period', 'SLA compliance by priority for tickets closed in the period'], answer: 3, explain: 'SLA compliance directly measures whether fixes meet their deadlines. Total open findings rises when scan coverage improves, and average CVSS says nothing about speed.' },
        { q: 'Mean time to remediate for P3 findings is 41 days, but the median is 14 days. What is the MOST likely explanation?', options: ['A few long-running tickets are pulling the mean up', 'The calculation is wrong, since the two should match', 'Most P3 tickets take longer than 41 days to close', 'The 90-day P3 SLA is too short for the team'], answer: 0, explain: 'A mean much higher than the median means a small number of outliers. Report the mean and call out the outliers by name.' },
        { q: 'Total open vulnerabilities rose 40 percent this month after 300 previously unscanned laptops were added to credentialed scanning. How should the analyst report this?', options: ['As a sign that security got worse, since open findings rose by 40 percent', 'By removing the new laptops from the report so the trend stays comparable', 'As improved visibility, with risk-weighted and per-asset metrics alongside the raw count', 'By reporting only CVSS 9.0 and above so the newly found low findings do not distort the trend'], answer: 2, explain: 'More coverage finds more of what was already there. Explain the cause and use rates and risk-based metrics so leadership is not misled.' },
        { q: 'Which item belongs in an executive vulnerability briefing rather than a technical remediation report?', options: ['Affected file versions on each server, with the fixed version beside them', 'The trend in SLA compliance and one decision leadership needs to make', 'Full CVSS 4.0 vectors for every finding, so leaders can see the severity', 'Registry keys and group policy settings each team must change'], answer: 1, explain: 'Executives need the trend, the main risk and the decision. Versions, vectors and registry keys belong in technical reports and tickets.' },
        { q: 'The same TLS weakness keeps reappearing on new web servers. Which action plan category addresses the root cause?', options: ['Patching the three new web servers again', 'Risk acceptance for TLS 1.0 on the new web servers, signed by the owner', 'Configuration management (fix the build image or baseline)', 'Awareness training for the web server administrators'], answer: 2, explain: 'A recurring configuration finding on new builds comes from the image or baseline. Fixing that is configuration management.' },
        { q: 'An external attack surface management tool finds a subdomain of the company domain pointing to a test server nobody in IT recognizes. What should happen FIRST?', options: ['Identify the owner and bring the asset under management (inventory, scanning, or decommission)', 'Ignore it, because assets missing from the CMDB are outside the scope of the scan program', 'Raise the CVSS score of all findings on the main portal until the test server is explained', 'Delete the DNS record immediately, without finding out who created the server or why'], answer: 0, explain: 'Shadow IT discovered by ASM must be identified, owned and either managed or removed. Assets that are not in the inventory are never scanned or patched.' },
        { q: 'Which statement BEST describes the difference between a KPI and an SLO in vulnerability reporting?', options: ['They mean the same thing; SLO is simply the newer name for a KPI in vulnerability reports', 'An SLO is the scanner\'s service level (its scan schedule and uptime); a KPI is the number of findings each scan reports', 'A KPI is set by the scanner vendor for each product; an SLO is set by each system owner for their team', 'A KPI measures performance (such as SLA compliance); an SLO is the target it is measured against (such as 90 percent)'], answer: 3, explain: 'The KPI is the measured value; the SLO is the objective it should meet.' },
        { q: 'A dashboard panel shows "SLA compliance: 98%". An auditor asks what it is missing. What is the BEST answer?', options: ['A different color scheme, so the green, amber and red thresholds are easier to read for the leadership audience', 'The as-of date, the period, and scan coverage, because 98 percent of half the estate is not 98 percent', 'The CVSS version used to score the findings behind the tickets in the period', 'The name of the scanner vendor and the plugin feed version used for the scans'], answer: 1, explain: 'Without a date, a period and the share of assets scanned, the number cannot be trusted or compared.' },
        { q: 'The risk register rates the Plant 1 HMI risk as Medium residual, next review in June. Today a threat intelligence report says ransomware groups are exploiting that exact HMI flaw at other manufacturers. What should happen?', options: ['Re-evaluate the risk now, update the register and tell the risk owner', 'Leave the rating alone until the scheduled June review', 'Close the register entry, since the flaw is already in a ticket', 'Move the risk to the cyber insurer by filing a notice of claim'], answer: 0, explain: 'Risk monitoring exists to catch changes like this. New threat intelligence is a trigger: the risk is re-rated now, the register is updated, and the owner decides whether the residual risk is still acceptable.' },
        { q: 'Kestrel moves its payroll to a SaaS provider. The contract makes the provider pay breach costs, and Kestrel adds cyber insurance. What risk does Kestrel still own?', options: ['None; the contract and the insurance transfer all of it', 'Only the cost of the insurance premium each year', 'The exposure of its employees\' data and its duty to manage the vendor', 'Only the risk of the provider going out of business'], answer: 2, explain: 'Transfer moves part of the financial impact, not the risk. If the provider is breached, Kestrel\'s employees\' data is still exposed, so Kestrel keeps the vendor in its risk register, reassesses it, and keeps the evidence that it did.' }
      ] },
      submit: {
        prompt: 'Write the executive summary and action plan of the Q1 2027 vulnerability report for Tom Brennan (CIO) and Jordan Smith (IT operations). Use the numbers you calculated. Include: a three-to-five sentence summary that leads with the conclusion, the three metrics you would put in front of the CIO and why, the oldest open P1 in business language, and at least three actions, each with an owner, a date and the decision or resource it needs.',
        minWords: 250,
        rubric: ['Leads with a clear conclusion in business language', 'Uses the calculated metrics correctly, with the as-of date and targets', 'Explains VM-1025 and its business impact without jargon', 'Gives at least three actions with owner, date and the decision or resource needed', 'Distinguishes what the CIO must decide from what IT can just do']
      }
    },
    {
      n: 4,
      title: 'Scenario "300 findings"',
      summary: 'Prioritize 300 findings into two sprints and brief the CIO in one page.',
      learn: { html: `
<p>Thursday 2027-04-01. This week Kestrel brought the Plant 2 laptops and the rest of the corporate endpoints into credentialed scanning. The result: <strong>300 open, validated findings</strong> across 73 assets. On Monday 2027-04-05, IT starts two two-week remediation sprints. CIO Tom Brennan has asked for a plan he can approve on Monday morning, and he wants it on one page.</p>
<p>Today you put the whole week together: prioritize with VM-STD-04, apply the sprint rules, group the work by fix, separate what cannot be fixed, and write the briefing. This is the work a vulnerability analyst does every month, at a larger scale.</p>

<h4>The sprint rules</h4>
<p>Dana Whitfield and Jordan Smith agreed on these rules with the CIO:</p>
<table>
<tr><th>Bucket</th><th>Rule</th></tr>
<tr><td>Sprint 1 (2027-04-05 to 2027-04-16)</td><td>Every finding that is P1 under VM-STD-04, <strong>or</strong> is KEV-listed with a KEV due date on or before 2027-04-16, <strong>and</strong> has a patch or fix available (patch_available = Y).</td></tr>
<tr><td>Exception track</td><td>Findings that meet the sprint 1 condition but have no fix available (patch_available = N). They get an exception under VM-STD-06 with verified compensating controls.</td></tr>
<tr><td>Sprint 2 (2027-04-19 to 2027-04-30)</td><td>All remaining P2 findings with a fix available.</td></tr>
<tr><td>Business as usual</td><td>Everything else (P3 and P4) is fixed within its normal SLA through regular patch cycles.</td></tr>
</table>
<p>Notice that a KEV due date pulls a finding into sprint 1 even when its VM-STD-04 priority is lower. A workstation browser flaw is P2 by risk score, but CISA's due date of 2027-04-07 lands inside sprint 1, and Kestrel's standard adopts KEV due dates. Overdue KEV findings (due dates already passed) also fall into sprint 1 because their due date is before 2027-04-16.</p>

<h4>Findings are counted; fixes are worked</h4>
<p>A list of 90 sprint findings sounds like 90 jobs. It is not. If one browser update closes the same CVE on 40 laptops and desktops, that is <strong>one change</strong>, deployed by endpoint management in rings over a few days as a standard change. The analyst's most valuable move on a big list is to group it:</p>
<ul>
<li><strong>By fix (vuln_id):</strong> how many distinct patches or configuration changes close the whole sprint?</li>
<li><strong>By owner team:</strong> who has to do the work, and is the load reasonable?</li>
<li><strong>By asset:</strong> which systems need a maintenance window, and how many changes can share one window?</li>
</ul>
<p>In Kestrel Search one <code>stats</code> answers the first question in a minute:</p>
<pre class="data">| inputlookup kestrel_findings_300
| eval ...                      (Monday's VM-STD-04 evals, then the sprint eval)
| search sprint="1"
| stats count AS findings, dc(asset) AS assets, values(owner_team) AS owners BY vuln_id, title
| sort - findings</pre>
<p>The <code>sprint</code> field is one you add yourself, with a <code>case()</code> that applies the rules above in order after the VM-STD-04 evals. Change <code>BY vuln_id, title</code> to <code>BY owner_team</code> or <code>BY asset</code> and the same search answers the other two questions.</p>

<h4>Matching fixes to change types and windows</h4>
<table>
<tr><th>Kind of fix</th><th>Change type and window at Kestrel</th></tr>
<tr><td>Endpoint browser, Office, PDF, archive utility updates</td><td>Standard change through endpoint management, deployment rings over five days</td></tr>
<tr><td>Windows and Linux server updates</td><td>Normal change, CAB on Tuesday, Saturday 22:00-02:00 window; domain controllers one per window; ERP first Saturday of the month only</td></tr>
<tr><td>Internet-facing P1 with a KEV due date before the next window</td><td>Emergency change through the emergency CAB</td></tr>
<tr><td>Configuration changes (disable a service, firewall rule, cloud setting)</td><td>Normal change; often fast, but still needs a back-out plan</td></tr>
<tr><td>Plant HMI with no fix</td><td>Exception track; compensating controls; replacement at the plant shutdown</td></tr>
</table>

<h4>Look for the root cause in the pattern</h4>
<p>Three hundred findings are also evidence about the program itself. Look at the shape of the data, not just the rows:</p>
<ul>
<li><strong>One asset with far more findings than its peers</strong> usually means it is not being managed: not checking in to endpoint management, missing from the patch group, or a device nobody owns. Fix the management gap and every future patch reaches it too.</li>
<li><strong>The same configuration finding on dozens of machines</strong> (SMB signing, local admin rights) points to the build image or group policy, not to each machine.</li>
<li><strong>Many overdue KEV findings on endpoints</strong> means the regular patch cycle is not reaching devices: off-network laptops, deferred reboots, or a broken deployment ring.</li>
<li><strong>Old KEV findings on servers</strong> usually mean a change was never approved or a window was never found: a governance problem for the CIO, not a technical one.</li>
</ul>
<p>Put the root causes in the briefing. A CIO can approve fixes to the process that stop the list from refilling; the analyst cannot.</p>

<h4>Capacity and sequencing</h4>
<p>A sprint is not a wish list. Before you promise dates, check the load against the people and windows that exist. Sprint 1 (2027-04-05 to 2027-04-16) contains exactly one Saturday server window, 2027-04-10; the next one, 2027-04-17, falls just after the sprint ends. Domain controllers go one per window, so two domain controllers with P1 findings cannot both be patched in sprint 1 without an emergency change or a CAB decision. ERP changes run only on the first Saturday of the month: 2027-04-03 is before sprint 1 starts and 2027-05-01 is after sprint 2 ends, so an ERP fix in sprint 2 needs either a special window or an honest date of 2027-05-01 in the plan. Endpoint rings take five working days. If the plan does not fit, say so in the briefing and ask for what would make it fit: an extra window, contractor hours, or a CAB decision to treat a fix as a standard change. Sequencing also matters: patch the internet-facing VPN before internal workstations, and the backup server before the file server, because those are the doors and the safety net.</p>

<h4>The one-page CIO briefing</h4>
<p>Tom Brennan reads the first three lines carefully and skims the rest. Structure it so those three lines carry the message.</p>
<ol>
<li><strong>Headline:</strong> one sentence with the risk and the plan, in this shape: "Of 300 open findings, [N] need fixing in the next two weeks; they come down to [F] fixes, and [X] plant items cannot be patched and will be covered by controls." Fill in your own numbers from the lab.</li>
<li><strong>Why now:</strong> the threat in business terms: the VPN, mail server and domain controllers have flaws that attackers are exploiting today; many KEV deadlines have already passed.</li>
<li><strong>The plan:</strong> sprint 1 and sprint 2 in fixes and owners, not CVE lists. Name the emergency change.</li>
<li><strong>What we cannot fix:</strong> the plant HMIs, the compensating controls, and the replacement date.</li>
<li><strong>Root causes:</strong> the unmanaged device, the endpoint patch gap, the governance delays, with one fix each.</li>
<li><strong>Decisions needed:</strong> no more than three. For example: approve the emergency VPN change; approve a second server window; require every Plant 2 device to enroll in endpoint management by a date.</li>
<li><strong>How progress will be reported:</strong> the five-panel dashboard, weekly during the sprints.</li>
</ol>
<div class="callout"><strong>Analyst tip:</strong> Never put a 300-row table in front of a CIO. Put the 300 rows in an appendix or a link, and on the page put the number of fixes, the owners, the dates and the decisions. If a reader has to do arithmetic to understand your briefing, rewrite it.</div>

<h4>Common mistakes on this scenario</h4>
<ul>
<li>Using CVSS bands instead of VM-STD-04, which pulls the isolated imaging bench into sprint 1 and drops the overdue KEVs.</li>
<li>Forgetting the KEV due-date rule, so browser and Office flaws with dates inside sprint 1 are left for sprint 2.</li>
<li>Putting the HMIs in sprint 1 even though no patch exists. A sprint item with no possible fix will fail and drag the metrics down; it belongs in the exception track.</li>
<li>Reporting "140 tickets" instead of "9 fixes", which makes the plan look impossible.</li>
<li>Skipping the root causes. The same list will be back next month.</li>
</ul>
<div class="callout"><strong>Exam tip:</strong> On scenario questions that hand you many findings, the best answer usually combines the strongest likelihood evidence (KEV, exposure) with asset criticality, then groups the work so it can be done. Answers that sort by CVSS alone, or that try to fix everything at once, are the distractors.</div>
` },
      lab: {
        title: 'Scenario: 300 findings into two sprints',
        intro: `<p>All 300 open, validated findings as of Thursday 2027-04-01 are loaded in Kestrel Search as the lookup <code>kestrel_findings_300</code>. Each row has the asset context (criticality, exposure, owner_team), the vulnerability (vuln_id, title, type, cvss31, EPSS of 2027-03-28, KEV flag and due date) and whether a fix is available. Start from the VM-STD-04 search you saved on Monday, point it at the 300 findings, add the sprint rules from today's lesson, and let the search do the counting.</p>`,
        steps: [
          { text: 'Open Kestrel Search from this lab. Load your saved "VM-STD-04 priority" search (or copy it from Monday\'s lesson), change the lookup to kestrel_findings_300, and check the priority counts with | stats count BY P (task 1).', min: 9 },
          { text: 'Add the sprint eval with case(), applying the rules in order, and count each bucket with | stats count BY sprint (tasks 2, 3 and 10). Save it as "Sprint plan".', min: 9 },
          { text: 'Filter to sprint 1 and group it by fix: stats count, dc(asset), values(owner_team) BY vuln_id, title (task 4). Then count by owner team and distinct assets (tasks 7 and 8).', min: 10 },
          { text: 'Across all 300, count assets per vuln_id, KEV findings per asset, and KEV findings past their due date on 2027-04-01 (tasks 5, 6 and 9). Look at the asset with the most KEV findings and decide what its pattern says.', min: 8 },
          { text: 'Give each sprint 1 fix a change type and window using the table in the lesson. Note any fix that does not fit inside sprint 1.', min: 8 },
          { text: 'Outline the one-page CIO briefing: headline, plan in fixes, exception track, root causes, three decisions.', min: 6 }
        ],
        search: { datasets: ['w12-kestrel-findings-300', 'w12-kestrel-findings-40'], query: '| inputlookup kestrel_findings_300 | stats count BY owner_team, exposure' },
        files: [
          { name: 'kestrel-findings-300.csv', path: 'data/labs/w12/kestrel-findings-300.csv', note: '300 findings, 14 columns. Lookup kestrel_findings_300 in Kestrel Search.' },
          { name: 'kestrel-findings-40.csv', path: 'data/labs/w12/kestrel-findings-40.csv', note: 'Monday\'s 40 findings, useful for checking your VM-STD-04 search against known results.' }
        ],
        data: `
<h4>Fields in kestrel_findings_300</h4>
<table>
<tr><th>Field</th><th>Meaning</th></tr>
<tr><td>id</td><td>Finding ID, G-001 to G-300</td></tr>
<tr><td>asset, criticality, exposure, owner_team</td><td>Asset context from the CMDB</td></tr>
<tr><td>vuln_id, title, type</td><td>Scanner check ID, description, and CVE / Configuration / Custom code</td></tr>
<tr><td>cvss31</td><td>CVSS 3.1 Base score from the scanner</td></tr>
<tr><td>epss</td><td>EPSS probability on 2027-03-28 (empty when there is no CVE)</td></tr>
<tr><td>kev, kev_due</td><td>Y if in CISA KEV, and its due date</td></tr>
<tr><td>patch_available</td><td>Y if a vendor fix or configuration fix exists; N if none exists</td></tr>
<tr><td>first_seen</td><td>Scan date when the finding was first detected</td></tr>
</table>
<h4>Sprint rules as SPL (add after the VM-STD-04 evals)</h4>
<pre class="data">| eval s1=if(P="P1" OR (kev="Y" AND kev_due&lt;="2027-04-16"), 1, 0)
| eval sprint=case(s1=1 AND patch_available="Y", "1",
                   s1=1 AND patch_available="N", "exception",
                   P="P2" AND patch_available="Y", "2",
                   true(), "BAU")</pre>`,
        tasks: [
          { q: 'How many of the 300 findings are P1 under VM-STD-04?', accept: ['10', 'ten'], hint: 'Your VM-STD-04 evals, then | stats count BY P. Do not forget the KEV internet-facing override.', explain: 'Ten findings are P1: the VPN command injection, the mail server SSRF, the print spooler and Kerberos flaws on both domain controllers, the backup console bypass, the sudo flaw on KST-WEB-01 and aws:portal-app-01, and the KEV path traversal on KST-WEB-01 (P1 by override).' },
          { q: 'How many findings go into sprint 1?', accept: ['85', 'eighty-five', 'eighty five'], hint: '| stats count BY sprint', explain: '91 findings meet the P1-or-KEV-due condition; 6 of them have no fix (plant HMIs), leaving 85 for sprint 1. Most are endpoint KEV findings pulled in by their due dates.' },
          { q: 'How many findings go to the exception track?', accept: ['6', 'six'], hint: 'Same condition as sprint 1, but patch_available = N.', explain: 'Six HMI findings: the project-transfer flaw (VS-60501) on all four HMIs and the unsupported-OS SMBv1 flaw (VS-60503) on KST-HMI-03 and KST-HMI-04. They need VM-STD-06 exceptions with compensating controls, not sprint tickets, which is what the scanner\'s WillNotFix solution type told you on Tuesday.' },
          { q: 'How many distinct fixes (vuln_ids) cover all of sprint 1?', accept: ['12', 'twelve'], hint: '| search sprint="1" | stats count BY vuln_id, then count the rows (or | stats dc(vuln_id)).', explain: '85 findings collapse into 12 vuln_ids. Three endpoint updates (browser, Office, archive utility) account for 70 of the 85. That is the sentence that makes the plan look achievable to the CIO.' },
          { q: 'Which vuln_id appears on the most assets?', accept: ['VS-20101', 'vs20101', 'vs 20101'], hint: '| stats dc(asset) AS assets BY vuln_id, title | sort - assets', explain: 'VS-20101, the KEV-listed browser use-after-free, is on 39 assets. One standard change through endpoint management closes all of them.' },
          { q: 'Which asset has the most KEV findings?', accept: ['KST-LT-0826', 'kst-lt-0826.corp.kestrelmfg.example'], hint: '| search kev="Y" | stats count BY asset | sort - count', explain: 'KST-LT-0826 has four KEV findings and 11 findings in total, more than any other asset. Every endpoint update is missing, which means it is not receiving patches at all: check whether it is enrolled in endpoint management. Fixing that gap is worth more than fixing its 11 findings one by one.' },
          { q: 'Which owner team has the most sprint 1 findings?', accept: ['Desktop Support', 'desktop'], hint: '| search sprint="1" | stats count BY owner_team', explain: 'Desktop Support owns 71 of the 85 sprint 1 findings, but almost all of them are three endpoint updates. Server Ops has only 10 findings, yet those need CAB approval and maintenance windows, so they are the harder part of the plan.' },
          { q: 'How many distinct assets does sprint 1 touch?', accept: ['56', 'fifty-six', 'fifty six'], hint: '| search sprint="1" | stats dc(asset)', explain: 'Sprint 1 touches 56 assets. Most are endpoints in deployment rings; the servers among them must be scheduled into maintenance windows, with domain controllers one per window.' },
          { q: 'On 2027-04-01, how many KEV findings are already past their KEV due date?', accept: ['49', 'forty-nine', 'forty nine'], hint: '| where kev="Y" AND kev_due<"2027-04-01" | stats count', explain: '49 KEV findings are overdue, including the Office flaw due 2027-03-30 and older endpoint, server and HMI entries. That number belongs in the briefing headline area: it is what an auditor or insurer would ask about first.' },
          { q: 'How many findings go into sprint 2?', accept: ['17', 'seventeen'], hint: '| stats count BY sprint, after the sprint 1 and exception rules have taken their findings.', explain: '17 P2 findings remain for sprint 2, among them the portal upload flaw (R = 16), the ERP deserialization flaw, the Windows Server RPC update on five servers and the remote desktop flaw on both OT jump hosts. Everything else (P3 and P4) stays on normal SLAs.' }
        ]
      },
      check: { title: 'Week 12 exam', questions: [
        { q: 'A vendor advisory gives CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:H/SI:H/SA:N. What does the vector tell the analyst?', options: ['The flaw has no impact anywhere, because every Vulnerable System impact metric is None, so it can be ignored', 'Exploitation does not directly affect the vulnerable system, but has high confidentiality and integrity impact on systems beyond it', 'The flaw requires physical access to a subsequent system, and has high confidentiality and integrity impact only on the vulnerable system', 'The vector is invalid because Scope is missing, so the advisory must be rescored with CVSS 3.1 first'], answer: 1, explain: 'VC/VI/VA:N with SC:H and SI:H means the damage lands on subsequent systems, such as users\' sessions or connected systems. Scope does not exist in 4.0.' },
        { q: 'Which CVSS 4.0 metric group adds context such as Safety and Automatable but never changes the numerical score?', options: ['Base', 'Threat', 'Environmental', 'Supplemental'], answer: 3, explain: 'Supplemental metrics (Safety, Automatable, Recovery, Value Density, Vulnerability Response Effort, Provider Urgency) inform decisions without changing the score.' },
        { q: 'An analyst leaves Exploit Maturity (E) as Not Defined when scoring a CVSS 4.0 vector. How is it treated in the score?', options: ['As Unreported, lowering the score', 'As Proof-of-Concept, the middle value', 'The score cannot be computed', 'As Attacked, the worst case'], answer: 3, explain: 'In 4.0, an undefined Exploit Maturity is scored as Attacked so the score is never understated. Setting E:U lowers it.' },
        { q: 'In CVSS 3.1, what does S:C in a vector mean?', options: ['A successful exploit can affect components beyond the vulnerable component\'s security authority', 'The attack requires a user to click a link or open a file before it succeeds', 'The vulnerability is in a cloud service rather than in software the customer installs and runs itself', 'The confidentiality impact is critical, the highest value the metric can take'], answer: 0, explain: 'Scope Changed means impact can cross a security boundary. 4.0 replaced this with separate subsequent-system impact metrics.' },
        { q: 'Which finding does EPSS give NO information about?', options: ['A CVE in a widely used browser installed on every workstation', 'A CVE listed in CISA KEV with a due date next month', 'A flaw in Kestrel\'s own customer portal code that has no CVE', 'A CVE published last week that has no public exploit yet'], answer: 2, explain: 'EPSS scores published CVEs only. Custom code and configuration findings need likelihood from validation and exposure.' },
        { q: 'An analyst needs to know the deadline CISA set for remediating a KEV entry. Which catalog field holds it?', options: ['dateAdded', 'dueDate', 'requiredAction', 'knownRansomwareCampaignUse'], answer: 1, explain: 'dueDate is the remediation deadline. dateAdded is when it entered the catalog; requiredAction says what to do.' },
        { q: 'Kestrel is a private manufacturer. Which statement about BOD 22-01 is MOST accurate for Kestrel?', options: ['Kestrel is legally bound by it, because it supplies parts to companies that sell to the government', 'It forbids private companies from using KEV due dates, which are reserved for federal agencies', 'It binds federal civilian agencies; Kestrel can adopt KEV due dates voluntarily as a strong prioritization signal', 'It only covers vulnerabilities with CVSS 9.0 or higher, so most of Kestrel\'s 300 findings fall outside its due dates'], answer: 2, explain: 'BOD 22-01 binds federal civilian executive branch agencies. CISA recommends that all organizations use KEV in prioritization.' },
        { q: 'Using SSVC, which outcome means remediate within standard timelines but monitor closely because the vulnerability has characteristics that could change its priority?', options: ['Track*', 'Track', 'Attend', 'Act'], answer: 0, explain: 'Track* keeps standard timelines but flags the item for closer monitoring. Attend and Act involve management attention and faster remediation.' },
        { q: 'Two findings: (A) CVSS 9.8, no KEV, EPSS 0.004, on an isolated test bench; (B) CVSS 6.5, KEV-listed, on the internet-facing VPN. Which should be fixed FIRST and why?', options: ['A, because its CVSS score is higher and a 9.8 is always handled before a 6.5', 'Both at the same time, because both are vulnerabilities and both have a CVSS score', 'Neither yet, because both scores are below 10.0 and the isolated bench is offline for the rest of the week anyway', 'B, because active exploitation and internet exposure on a critical asset make its risk far higher'], answer: 3, explain: 'Risk combines likelihood and impact. KEV plus internet exposure on a critical asset outweighs a high CVSS score on an isolated, low-value system.' },
        { q: 'An analyst adjusts a vendor CVSS 4.0 Base score for Kestrel by setting MAV:A because the service is reachable only from a restricted administrative segment. No Threat metrics are set. How should the result be labeled?', options: ['CVSS-B', 'CVSS-BE', 'CVSS-BT', 'CVSS-BTE'], answer: 1, explain: 'Base plus Environmental (modified base metrics) without Threat metrics is CVSS-BE.' },
        { q: 'A legacy plant controller cannot be patched. Which combination is the BEST set of compensating controls to document in the exception?', options: ['Restrict network access to approved jump hosts, alert on any other source reaching the service, and keep a tested configuration backup', 'Raise the CVSS score so the finding stays visible, then close the ticket as an accepted risk', 'Install a desktop antivirus product on the controller, even though the vendor does not support it, and alert on its detections', 'Remove the controller from the scanner scope so it stops reporting findings that cannot be fixed, and record that decision in the CMDB'], answer: 0, explain: 'Segmentation, monitoring and recovery reduce likelihood, detection time and impact without breaking vendor support. Removing the device from scanning hides the risk.' },
        { q: 'A critical server has had an open P1 finding for 60 days because no team will claim the server in the CMDB and the CAB will not approve a change without a business owner. Which inhibitor is this?', options: ['Degrading functionality', 'Legacy system', 'Organizational governance', 'Memorandum of understanding'], answer: 2, explain: 'Missing ownership and approval authority is a governance problem. The fix is to assign an owner and escalate through the CISO, not to patch around the process.' },
        { q: 'A plant HMI exception expires today. The SOC has not re-verified the compensating controls this month and the replacement has slipped. What should the analyst do FIRST?', options: ['Quietly extend the expiry by six months, because the replacement date has already slipped once this year', 'Re-verify the controls and route a renewal decision, with the new date, to the required approvers', 'Close the finding, because an approved exception already existed for the whole quarter', 'Delete the exception record and reopen the finding as a new P1 with a fresh SLA clock'], answer: 1, explain: 'Expiry triggers review. Verify the controls still work and get a fresh decision from the people with authority to accept the risk.' },
        { q: 'A KEV deadline falls on Friday. The next server maintenance window is Saturday night. The asset is internet-facing. Which change type fits?', options: ['Standard', 'Normal', 'No change is needed until the next quarter', 'Emergency'], answer: 3, explain: 'The normal path cannot meet the deadline for an actively exploited, exposed asset, so the emergency change process applies.' },
        { q: 'Which pair of metrics together BEST shows both how fast fixes happen and whether deadlines are met?', options: ['Total findings and average CVSS', 'Scanner uptime and number of plugins', 'Number of exceptions and number of analysts', 'MTTR by priority and SLA compliance by priority'], answer: 3, explain: 'MTTR shows speed; SLA compliance shows whether the promise was kept. An acceptable average can hide late individual fixes.' },
        { q: 'Recurrence for "SMB signing not required" is high on newly deployed desktops. What action plan category fixes the root cause?', options: ['Configuration management: correct the group policy or build image', 'Risk acceptance for all desktops until the next hardware refresh', 'Awareness training for end users who set up the new desktops', 'Changing the scanner vendor, since the result keeps reappearing'], answer: 0, explain: 'A setting that returns on new builds comes from the baseline. Fix the image or policy once and the finding stops recurring.' },
        { q: 'Forty sprint findings are the same KEV browser flaw on 40 endpoints. How should the remediation plan present this work?', options: ['As 40 separate emergency changes, one per endpoint, so each finding has its own approval', 'As 40 exceptions, because endpoint browsers update themselves outside change control', 'As one standard change deployed through endpoint management in rings, tracked against 40 findings', 'As a single P4 item, because one browser update cannot be a high priority on its own'], answer: 2, explain: 'Group findings by fix. One tested update deployed in rings is a standard change that closes all 40 findings.' },
        { q: 'An external attack surface management tool reports a new certificate in certificate transparency logs for dev-portal.kestrelmfg.example, which is not in the CMDB. What does this MOST likely indicate?', options: ['A false positive in the CT log, because certificate transparency also records test certificates', 'A newly exposed asset, possibly shadow IT, that needs an owner, scanning, or decommissioning', 'An expired certificate on the main portal that the CA has re-issued under a new name', 'A KEV entry for the portal, because CT logs track certificates for known exploited systems'], answer: 1, explain: 'Certificate transparency reveals publicly trusted certificates for your domains. An unknown subdomain is a discovered asset that must be brought under management.' },
        { q: 'Which content is MOST appropriate for the first lines of a one-page CIO briefing on vulnerability remediation?', options: ['A table of all 300 findings with CVSS vectors, sorted by score so the worst come first', 'Scanner plugin output for each server, so the CIO can see the evidence for every finding', 'The headline risk, the plan in number of fixes with owners and dates, and the decisions needed', 'A short history of the CVSS standard, so the CIO understands why the scores changed'], answer: 2, explain: 'Executives need the conclusion, the plan and the asks. Detail goes in an appendix or the technical report.' },
        { q: 'IT operations marks a P1 ticket "done" but a rescan the next morning still detects the vulnerable version. What should the analyst do?', options: ['Keep the ticket open, return it with the rescan evidence, and track it against the original SLA', 'Close the ticket anyway because IT said it was done, and let the next weekly scan reopen it', 'Lower the priority to P3, because the owner has already attempted the fix once', 'Open a new ticket for the rescan result and reset the SLA clock from today'], answer: 0, explain: 'Closure requires verification. The SLA clock does not restart, and the evidence goes back to the owner.' }
      ] },
      submit: {
        prompt: 'Portfolio deliverable: Remediation plan + VM dashboard + CIO briefing. Produce three parts. (1) Remediation plan: sprint 1, the exception track and sprint 2, grouped by fix (vuln_id) with owner team, change type, window or date, and how each fix will be verified. (2) VM dashboard spec: the five panels from Wednesday, each with its question, metric definition, visualization, threshold and audience, filled in with the Q1 values you calculated. (3) One-page CIO briefing for Tom Brennan: headline, plan in fixes, what cannot be fixed and how it is covered, root causes, and no more than three decisions.',
        minWords: 350,
        rubric: ['Remediation plan uses VM-STD-04 and the sprint rules correctly and groups work by fix with owners, change types and dates', 'Exception track items have compensating controls, approvers and an expiry consistent with VM-STD-06', 'Dashboard spec has five panels with defined metrics, thresholds and audiences, using correct Q1 values', 'CIO briefing leads with the risk and plan in business language and asks for no more than three clear decisions', 'Identifies at least two root causes (such as the unmanaged laptop and the endpoint patch gap) with a process fix for each'],
        portfolio: true
      }
    }
  ]
});
