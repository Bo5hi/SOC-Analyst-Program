window.SOC_addTechniques([
  { id: 'T1490', name: 'T1490 Inhibit System Recovery' },
  { id: 'T1486', name: 'T1486 Data Encrypted for Impact' },
  { id: 'T1135', name: 'T1135 Network Share Discovery' },
  { id: 'T1003.001', name: 'T1003.001 OS Credential Dumping: LSASS Memory' },
  { id: 'T1547.001', name: 'T1547.001 Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder' },
  { id: 'T1071.001', name: 'T1071.001 Application Layer Protocol: Web Protocols' },
  { id: 'T1048', name: 'T1048 Exfiltration Over Alternative Protocol' }
]);

window.SOC_addAlerts([
  { id: 'w13-queue', week: 13, title: 'IR desk queue (Monday)', note: 'Monday 2027-04-05, day shift on the IR desk. Several tickets are about evidence, holds and authority rather than malware. Use the Investigate buttons before you decide. Model answers are shown after each submission.' }
], [
{
  id: 'KST-13101', set: 'w13-queue', time: '2027-04-05 07:06 CDT', source: 'EDR', toolSeverity: 'High',
  title: 'Shadow copy deletion blocked on a Plant 2 laptop',
  context: [['User', 'kbrandt (Plant 2, production scheduler)'], ['Host', 'KST-LT-0742 (10.40.12.42, Rolla)'], ['Asset criticality', 'Medium (Plant 2 laptop with access to production schedules)']],
  evidence: `06:38 CDT  msedge.exe downloaded Shift_Roster_April.zip from roster-share.test
06:41 CDT  Shift_Roster_April.exe (unsigned) ran from Downloads, wrote
           C:\\ProgramData\\SyncCache\\scache.exe and a Run key for it
06:52 CDT  scache.exe -> net.exe view /all, then TCP 445 to 23 Plant 2 hosts in 4 minutes
07:04 CDT  scache.exe -> cmd.exe /c vssadmin delete shadows /all /quiet & wmic shadowcopy delete
           BLOCKED: cmd.exe and vssadmin.exe terminated. scache.exe is still running.`,
  pivots: [['EDR fleet search', 'The scache.exe hash is on KST-LT-0742 only.'], ['Kestrel IR plan, section 3', 'Ransomware or other destructive activity on any system is SEV1. Deleting shadow copies is how ransomware removes the easy way back.'], ['Kestrel IR plan, section 6', 'Contain with EDR network isolation; do not power off.']],
  links: [{ label: 'Open KST-LT-0742 in Kestrel EDR', tool: 'edr', scenario: 'w13-ir-desk', host: 'KST-LT-0742', view: 'host', tab: 'tree' }],
  answer: { disposition: 'tp', severity: 'P1', techniques: ['T1490', 'T1135', 'T1204.002', 'T1547.001'], escalate: true },
  explain: 'A ransomware precursor caught before encryption. The EDR blocked the shadow copy deletion (T1490) but the binary that ordered it is still running, it has a Run key (T1547.001, also accepted), and it has already probed 23 Plant 2 hosts over SMB (T1135): it is choosing targets. Destructive activity on any system is SEV1 under the plan, so true positive, P1, escalate now. Recommend immediate EDR isolation of KST-LT-0742 (not power off), then scope the 23 hosts it touched and the roster-share.test download.'
},
{
  id: 'KST-13102', set: 'w13-queue', time: '2027-04-05 07:35 CDT', source: 'EDR (behavioral rule DR-36)', toolSeverity: 'High',
  title: 'Possible ransomware: mass high-entropy file writes on KST-BKP-01',
  context: [['Host', 'KST-BKP-01 (backup server, 10.20.6.10)'], ['Process', 'bkjob.exe, child of bkagent.exe (signed, Backup Software Vendor Inc.), account svc_backup'], ['Asset criticality', 'Critical (backups for every server)']],
  evidence: `Sunday 21:00 CDT to Monday 06:55 CDT  bkjob.exe wrote 9,412 new files
  E:\\Repository\\KST-FS-01\\2027-04-05\\blk*.kbk     average entropy 7.99
Files renamed: 0    Existing files modified: 0    Ransom notes: 0    Shadow copy commands: 0
Source read over SMB from KST-FS-01: 384.5 GB read, 401.2 GB written`,
  pivots: [['Change calendar', 'CHG-2318: "Enable AES-256 encryption at rest for KST-FS-01 backup jobs; first encrypted full run Sunday 21:00 to Monday 07:00 CDT." Approved, owner jsmith.'], ['Backup console', 'Job FS01-Weekly-Full completed 06:55 CDT: Success, 9,412 objects.'], ['MDR overnight summary', 'DR-36 fired at 22:05 CDT Sunday on KST-BKP-01. Left for the day shift because a change was scheduled.']],
  links: [{ label: 'Open KST-BKP-01 in Kestrel EDR', tool: 'edr', scenario: 'w13-ir-desk', host: 'KST-BKP-01', view: 'host', tab: 'timeline' }],
  answer: { disposition: 'btp', severity: 'P4', techniques: ['none', 'T1486'], escalate: false },
  explain: 'DR-36 fired on what it measures: 9,412 high-entropy files really were written. The activity is authorized and expected: a signed backup job wrote new, encrypted backup containers into its own repository during the approved CHG-2318 window, and no existing file was renamed or modified on either server. Real activity with an approved cause is a benign true positive by the Week 1 two-question test, P4 (a false positive would mean the writes never happened). Raise a tuning request scoped to signed bkjob.exe writing *.kbk under E:\\Repository, nothing broader. Note that real ransomware crews do go after backup servers, which is why the rule exists.'
},
{
  id: 'KST-13103', set: 'w13-queue', time: '2027-04-05 08:02 CDT', source: 'Endpoint management correlation', toolSeverity: 'Medium',
  title: 'Remote wipe queued for a device on the evidence hold list',
  context: [['Device', 'KST-LT-0311 (Plant 1 laptop, user tvance)'], ['Requested by', 'dnoble (Plant 1 IT technician)'], ['Case', 'KST-IR-2027-0401-02, case #38 in the Case Manager']],
  evidence: `07:58 CDT  Intune: "Wipe" queued for KST-LT-0311 by dnoble; runs at the device's next check-in
Ticket SD-88412 (dnoble): "tvance has been on a loaner since Thursday. The SOC is done with
this laptop. I queued a wipe so it is clean when I pick it up at 13:00 and hand it back."
Device state: last check-in 2027-04-01 11:01 CDT, offline since`,
  pivots: [['Kestrel SOC runbook RB-12', 'Any request to wipe, reimage, repair or release a device that is evidence in an open case is put on hold by Tier 1 and escalated to the case\'s technical lead.'], ['Case Manager', 'Case #38 holds the evidence status and any legal hold for this laptop.']],
  links: [{ label: 'Open case #38 in Kestrel Case Manager', tool: 'cases', scenario: 'w13-tabletop' }],
  answer: { disposition: 'tp', severity: 'P3', techniques: ['none'], escalate: true },
  explain: 'Case #38 shows the SSD (item 03) has not been imaged yet (booked for Tuesday) and legal hold LH-2027-004 forbids any wipe, reimage or return. The queued wipe would run the moment anyone powers the laptop on, including for imaging, and destroy evidence under a hold: spoliation. The rule fired on a real, unauthorized action, so true positive. No compromise is involved, so P3, but RB-12 requires escalation to the technical lead (Marcus Chen). Recommend cancelling the Intune action now, telling dnoble why, and noting it in case #38.'
},
{
  id: 'KST-13104', set: 'w13-queue', time: '2027-04-05 08:20 CDT', source: 'Evidence integrity job', toolSeverity: 'Medium',
  title: 'Evidence integrity check failed: KST-IR-2027-0315-01 item 03',
  context: [['Evidence', 'KST-LT-0458_disk.E01, SSD image for case #36'], ['Job', 'Nightly EvidenceVerify.ps1 on KST-IT-WS-014'], ['Asset criticality', 'Evidence for a resolved case still under heightened monitoring']],
  evidence: `06:59 CDT  item03 KST-LT-0458_disk.E01   SHA1   627c021a46790e07102de26b1966e38ff5e00a56
                                         expected 1dc22b16f9c90d4ea8cd28e14354d588aab4c71f   MISMATCH
items 01 and 02 (SHA256): OK`,
  pivots: [['Job notes', 'The job uses SHA256 when the custody form has only a container SHA-256, and SHA1 when the form lists a SHA1 value.'], ['Custody form', 'Item 03 records two kinds of hash: FTK Imager\'s hashes of the acquired data, and the SHA-256 of the .E01 file at acquisition.']],
  links: [{ label: 'Open the forensic workstation in Kestrel Terminal', tool: 'terminal', scenario: 'w13-evidence' }],
  answer: { disposition: 'fp', severity: 'P4', techniques: ['none'], escalate: false },
  explain: 'Get-FileHash on the .E01 gives the same SHA-256 that was recorded for the container at acquisition, so the evidence has not changed. The job hashed the .E01 container with SHA-1 and compared it with FTK Imager\'s SHA-1 of the acquired drive data (from the .E01.txt summary). Those two values are never equal. The condition the alert reports, changed evidence, did not happen: false positive, P4. Fix the job to compare container with container (or re-verify the image in FTK Imager) and note the check in case #36.'
},
{
  id: 'KST-13105', set: 'w13-queue', time: '2027-04-05 08:50 CDT', source: 'Evidence locker and custody system', toolSeverity: 'Low',
  title: 'Evidence checked out with no return entry: KST-IR-2027-0401-02 item 01',
  context: [['Evidence', 'Item 01, memory image of KST-LT-0311 on EV-USB-07 (bag A1187)'], ['Last transfer', 'Row 3, 2027-04-02: Dana Whitfield to Marcus Chen, memory analysis'], ['Case', '#38, under legal hold LH-2027-004']],
  evidence: `Custody system: item 01 has been out of locker L-2 for 3 days (no return row after row 3).
Locker inventory 07:40 CDT today (Dana Whitfield): item 01 is in locker L-2, bag A1187, seal intact.`,
  pivots: [['Kestrel evidence procedure', 'Every return to the locker gets a transfer row signed by both people. A gap is documented in a signed memo by the people involved, the item is rehashed, and the result is recorded.']],
  links: [{ label: 'Open the forensic workstation in Kestrel Terminal', tool: 'terminal', scenario: 'w13-evidence' }],
  answer: { disposition: 'tp', severity: 'P3', techniques: ['none'], escalate: false },
  explain: 'The transfer log ends with Marcus Chen receiving item 01 at 19:10 UTC on 04-02, and the badge log shows him opening locker L-2 at 22:46 UTC that night: he put it back without a return row. The rehash of item 01 matches the custody form, so the evidence is unchanged, but the gap in the record is real and the item is under a legal hold. True positive, P3, no compromise and no escalation: record the rehash, and get a signed memo from Marcus Chen and Dana Whitfield explaining the return.'
},
{
  id: 'KST-13106', set: 'w13-queue', time: '2027-04-05 09:15 CDT', source: 'Ticketing system (General Counsel)', toolSeverity: 'Medium',
  title: 'Legal hold LH-2027-006: preserve logs for the Brightline Steel dispute',
  context: [['Requester', 'General Counsel'], ['Scope', 'Mail trace, proxy and Entra ID sign-in logs for mreyes and kpatel, from 2027-02-18 to today'], ['Matter', 'Supplier dispute over the February "Invoice overdue" lure (case #14)']],
  evidence: `"Please preserve all log data for mreyes and kpatel from 2027-02-18 onward and suspend any
deletion until I release this hold in writing. Confirm by reply when done."
SIEM index retention: proxy 47 days, mail trace 90 days, Entra ID sign-ins 365 days`,
  pivots: [['Retention check', 'Proxy events roll off after 47 days. The oldest proxy events in the SIEM are from 2027-02-17; events from 2027-02-18 are deleted at 00:00 UTC on Wednesday 2027-04-07.'], ['Kestrel SOC runbook RB-07 (legal holds)', 'Tier 1 extends retention for the named data (SIEM indexes, EDR telemetry, a mailbox hold request to IT), records each change in the ticket and confirms to General Counsel. A hold is P2 when any covered data is within 72 hours of automatic deletion, otherwise P3. Escalate only if covered data has already been deleted.']],
  answer: { disposition: 'btp', severity: 'P2', techniques: ['none'], escalate: false },
  explain: 'A legitimate, authorized request, so benign true positive. The clock is what matters: the 2027-02-18 proxy events are deleted at 00:00 UTC Wednesday, about 34 hours after this 09:15 CDT (14:15 UTC) ticket, inside the 72-hour window, so RB-07 makes it P2. Nothing has been lost yet, so Tier 1 does the work without escalating: extend proxy retention (and confirm mail trace and sign-ins are covered), record each change, and confirm to General Counsel in writing. Missing this deadline would be spoliation by inaction.'
},
{
  id: 'KST-13107', set: 'w13-queue', time: '2027-04-05 09:40 CDT', source: 'MDR provider', toolSeverity: 'Medium',
  title: 'MDR isolated KST-IT-WS-007 overnight (LSASS dump); IT asks for release',
  context: [['Actor', 'KESTREL\\adm_lpark (IT operations, Windows engineer)'], ['Host', 'KST-IT-WS-007 (IT admin workstation, 10.10.40.27)'], ['Asset criticality', 'High (admin workstation)']],
  evidence: `02:05 CDT  adm_lpark interactive logon at the console of KST-IT-WS-007
02:14 CDT  procdump64.exe -accepteula -ma lsass.exe C:\\Temp\\INC4602\\lsass_ws007.dmp
02:16 CDT  MDR isolated the host (contract rule: credential dumping on an admin workstation)
09:31 CDT  lpark in chat: "That was me, for the Microsoft support case. Please release my PC."`,
  pivots: [['Incident ticket INC-4602', 'Smart card logon failures on IT workstations. Microsoft support asked for a full LSASS dump from an affected machine. Opened 2027-04-02 by lpark.'], ['Change calendar', 'CHG-2320: "Capture LSASS dump on KST-IT-WS-007 for INC-4602." Approved, Monday 02:00 to 03:00 CDT, owner lpark.'], ['PAM', 'adm_lpark checked out at 02:03 CDT for CHG-2320, MFA satisfied.'], ['Kestrel IR plan, section 6.5', 'Tier 1 may release a workstation the MDR isolated once the activity is proven authorized by a change number and any sensitive output is secured.']],
  links: [{ label: 'Open KST-IT-WS-007 in Kestrel EDR', tool: 'edr', scenario: 'w13-ir-desk', host: 'KST-IT-WS-007', view: 'host', tab: 'tree' }],
  answer: { disposition: 'btp', severity: 'P4', techniques: ['T1003.001', 'none'], escalate: false },
  explain: 'Dumping LSASS (T1003.001) is exactly what the MDR rule should catch, and isolating overnight was right. The chat message alone proves nothing, but CHG-2320, the PAM checkout and the exact command and window do. Benign true positive, P4. Before releasing: the dump file holds the credentials of everyone logged on to that workstation, so have lpark hand it to Microsoft through the approved secure channel and delete it, then release the host and cite CHG-2320.'
},
{
  id: 'KST-13108', set: 'w13-queue', time: '2027-04-05 10:05 CDT', source: 'EDR (heightened-monitoring watchlist)', toolSeverity: 'Medium',
  title: 'Case #36 installer ran again on rebuilt KST-LT-0458',
  context: [['User', 'kfoster (Plant 1 engineer)'], ['Host', 'KST-LT-0458 (rebuilt 2027-03-31, 10.30.4.58)'], ['Case', '#36, resolved 2027-03-31, heightened monitoring until 2027-04-14']],
  evidence: `09:51 CDT  OneDrive.exe wrote C:\\Users\\kfoster\\OneDrive\\Desktop\\Tools\\PDFConvertPro_Setup.exe
09:58 CDT  explorer.exe -> PDFConvertPro_Setup.exe (SHA-256 on the case #36 watchlist)
09:58 CDT  PDFConvertPro_Setup.exe -> pdfconvert-cdn.test (198.51.100.231:443), every 10 minutes`,
  pivots: [['Case #36', 'The eradication tasks rebuilt the laptop and reset passwords. Read what they did not cover.']],
  links: [{ label: 'Open KST-LT-0458 in Kestrel EDR', tool: 'edr', scenario: 'w13-ir-desk', host: 'KST-LT-0458', view: 'host', tab: 'timeline' }, { label: 'Open case #36 in Kestrel Case Manager', tool: 'cases', scenario: 'w13-tabletop' }],
  answer: { disposition: 'tp', severity: 'P2', techniques: ['T1204.002', 'T1071.001'], escalate: true },
  explain: 'Recovery validation working as designed: the watchlist caught the same infostealer on the rebuilt laptop, and it is calling home again. The rebuild was clean, but Desktop is redirected into OneDrive, so the installer synced straight back and kfoster ran it again (T1204.002). The 10-minute callback to pdfconvert-cdn.test over 443 is a beacon (T1071.001, also accepted). Confirmed malware on one host: true positive, P2, escalate. Recommend isolating KST-LT-0458, reopening case #36, removing the file from OneDrive including its version history and recycle bin, and resetting kfoster\'s passwords again. Eradication has to cover cloud storage, not only the disk.'
},
{
  id: 'KST-13109', set: 'w13-queue', time: '2027-04-05 10:40 CDT', source: 'MDR provider', toolSeverity: 'High',
  title: 'MDR recommends isolating KST-ERP-01: encoded PowerShell from a service',
  context: [['Host', 'KST-ERP-01 (ERP server, 10.20.7.10)'], ['Process', 'powershell.exe -EncodedCommand, parent ErpScheduler.exe (signed, ERP Software Vendor Ltd.), account svc_erp'], ['Asset criticality', 'Critical (order processing for both plants)']],
  evidence: `10:02 CDT  vnd_erpsupport RDP session through the privileged access gateway
10:31 CDT  ErpScheduler.exe -> powershell.exe -NoProfile -NonInteractive -EncodedCommand JABtACAAPQAgAEkAbgB2AG8A...
10:31 CDT  powershell.exe -> updates.erp-vendor.example (192.0.2.239:443), 288 MB received
10:32 CDT  three .zip files written to C:\\ERP\\Patches\\2027.04, then ErpPatch.exe /apply
MDR note: "Encoded PowerShell on a critical server. Recommend immediate isolation."`,
  pivots: [['Change calendar', 'CHG-2322: "ERP quarterly patch 2027.04 by the ERP vendor, remote session, Monday 10:00 to 12:00 CDT." Approved by Tom Brennan (CIO).'], ['Vendor documentation', 'updates.erp-vendor.example is the vendor\'s published update host. The patch runbook downloads a manifest and packages, then runs ErpPatch.exe /apply.'], ['Kestrel IR plan, section 6.3', 'Servers are isolated only with the incident commander\'s approval.']],
  links: [{ label: 'Open KST-ERP-01 in Kestrel EDR', tool: 'edr', scenario: 'w13-ir-desk', host: 'KST-ERP-01', view: 'host', tab: 'tree' }],
  answer: { disposition: 'btp', severity: 'P4', techniques: ['T1059.001', 'none', 'T1059'], escalate: false },
  explain: 'Encoded PowerShell from a service on a critical server deserves a hard look, and the MDR was right to flag it. Decoded, the command downloads the 2027.04 manifest and packages from the vendor\'s documented update host and runs ErpPatch.exe, inside the CHG-2322 window and during the vendor\'s brokered session. Benign true positive, P4. Do not isolate: it is not malicious, and isolating the ERP server would stop order processing at both plants and needs the IC\'s approval anyway. Reply to the MDR with CHG-2322.'
},
{
  id: 'KST-13110', set: 'w13-queue', time: '2027-04-05 11:20 CDT', source: 'DLP', toolSeverity: 'High',
  title: 'Employee records with SSNs emailed to a personal address',
  context: [['User', 'rkline (HR, payroll specialist; resigned Friday, last day 2027-04-16)'], ['Host', 'KST-HR-WS-006'], ['Asset criticality', 'High (HR and payroll data)']],
  evidence: `11:12 CDT  To: r.kline.home@personal-mail.example
Subject:   "stuff to finish from home"
Attachment: payroll_adjustments_2027Q1.xlsx (412 rows, 412 SSN pattern matches, home addresses)
DLP policy "PII to external": audit only (policy still in test mode), alert raised`,
  pivots: [['HR', 'rkline\'s manager confirms there is no approved remote-work exception, and payroll data may not leave Kestrel systems.'], ['Message trace', 'Delivered. One message, no other external recipients today.'], ['Kestrel escalation rule', 'Any sign that data is leaving the company is escalated.']],
  answer: { disposition: 'tp', severity: 'P2', techniques: ['none', 'T1048'], escalate: true },
  explain: 'Personal information of 412 employees really left Kestrel to an address Kestrel does not control, with no exception covering it: true positive. Intent is unknown, and that is not Tier 1\'s call. P2, escalate: this needs HR (an employee\'s conduct), Legal (Missouri breach notification and the hold on her mailbox are counsel\'s decisions) and the IC, who may raise it if misuse is confirmed. Do not contact rkline yourself, preserve the message and DLP record, and recommend moving the DLP policy out of test mode. For the technique, either "none" or T1048 Exfiltration Over Alternative Protocol (data sent out by email rather than over a C2 channel) is accepted: ATT&CK models adversary behavior, and whether an employee\'s email counts as exfiltration depends on intent that is not yet known.'
}
]);

window.SOC_WEEKS.push({
  n: 13,
  status: 'ready',
  title: 'Incident response and digital forensics',
  goal: 'Run an investigation from first evidence to recovery and write both the technical report and the executive summary.',
  objectives: ['3.1', '3.2', '3.3', '4.2'],
  tools: ['SOC Console', 'Kestrel Case Manager', 'Kestrel Terminal', 'Volatility 3', 'Eric Zimmerman tools', 'Kestrel EDR', 'Kestrel Search'],
  deliverable: 'Full incident report + executive summary',
  days: [
    {
      n: 1,
      title: 'The incident response process',
      summary: 'IR life cycle, NIST SP 800-61 Rev. 3, an IR desk ticket queue and a ransomware tabletop in the Case Manager.',
      learn: { html: `
<p>For twelve weeks you have triaged alerts, hunted, and investigated. This week is about what happens after someone says "this is an incident." An <strong>incident</strong> is an event that actually or potentially harms the confidentiality, integrity or availability of systems or data, or violates security policy. Most alerts never become incidents. The ones that do need a process, because the pressure is high, many people are involved, and mistakes made in the first hour (wiping a disk, tipping off the attacker, missing a legal deadline) cannot be undone.</p>
<p>Incident response (IR) is a team sport. A Tier 1 analyst rarely leads an incident, but you will be in the room: you found the alert, you know the timeline, and you will be asked to collect evidence, run queries, and write parts of the report. This week teaches the process from the first page to the final report.</p>

<h4>The IR life cycle as CySA+ uses it</h4>
<p>CySA+ questions are built on the classic four-phase life cycle that most IR plans still follow. Learn it cold, because many exam questions ask "which phase is this?" or "what should happen FIRST?"</p>
<table>
<tr><th>Phase</th><th>What happens</th><th>Kestrel example</th></tr>
<tr><td>1. Preparation</td><td>Policy, IR plan, playbooks, trained people, tools, logging, contact lists, retainer contracts, tabletop exercises. Everything done before the incident.</td><td>EDR on every laptop, the IR plan signed by the CISO, a forensic laptop kept charged, the insurer's hotline in the plan.</td></tr>
<tr><td>2. Detection and analysis</td><td>Spot the signs, confirm it is real, decide scope and severity, document from minute one.</td><td>An EDR alert for shadow copy deletion on a file server is triaged, confirmed, and declared a SEV1.</td></tr>
<tr><td>3. Containment, eradication and recovery</td><td>Stop the spread, remove the attacker and their tools, restore normal operations safely.</td><td>Isolate hosts, disable stolen accounts, remove persistence, rebuild the laptop, restore files from a clean backup.</td></tr>
<tr><td>4. Post-incident activity</td><td>Lessons learned, root cause, report, metrics, and changes to controls and the plan.</td><td>A lessons-learned meeting finds that admins log on to workstations with domain admin accounts, and a tiering project starts.</td></tr>
</table>
<p>Two points the exam likes. First, the cycle is a loop: post-incident lessons feed back into preparation, and detection and analysis often restarts during containment when you find a new host. Second, the phases overlap. You keep analyzing while you contain; you do not stop investigating just because a host is isolated.</p>
<p><strong>The same cycle, cut into more pieces.</strong> Many sources, including CompTIA's own CySA+ course material, list the phases separately: preparation, detection, analysis, containment, eradication, recovery, and post-incident activity (where lessons learned happen). It is the same work as the four phases above, with each combined phase split out. If a question lists seven phases, the order is the same: analysis comes before containment, and containment comes before eradication. The SOC workflow from week 1 (detection, triage, investigation, response, eradication and recovery, post-incident improvement) is the analyst's view of the same cycle.</p>
<p>Questions may use the SOC workflow names, so know where each one starts and stops:</p>
<table>
<tr><th>SOC workflow name</th><th>What it covers</th></tr>
<tr><td>Threat intelligence and preparation</td><td>Ongoing, not one step: intelligence, playbooks, tools and training kept ready the whole time.</td></tr>
<tr><td>Detection</td><td>Spotting the activity and confirming it is malicious, for example reading a reported email's headers and finding the bad link.</td></tr>
<tr><td>Triage</td><td>Prioritizing and classifying the confirmed event: how severe, which category, who handles it.</td></tr>
<tr><td>Investigation</td><td>Scoping: which hosts, accounts and data, and how the attacker got in.</td></tr>
<tr><td>Response</td><td>Containment and immediate mitigation: isolate hosts, block indicators, disable accounts.</td></tr>
<tr><td>Eradication and recovery</td><td>Remove the attacker's tools and the flaw they used, then bring systems back online and validate that they work.</td></tr>
<tr><td>Post-incident improvement</td><td>Lessons-learned meetings, after-action report, root cause, and changes to controls and playbooks.</td></tr>
</table>
<p>In everyday SOC talk, "triage" often includes confirming the alert, as it did in week 1. In these exam questions, confirming is detection and triage is the ranking that follows.</p>
<div class="callout"><strong>Exam tip:</strong> When a question asks what to do FIRST after confirming an incident, the answer is usually a containment or evidence-preservation action, not eradication. You remove malware after you know its scope, otherwise you clean one host while the attacker stays on three others.</div>

<h4>NIST SP 800-61 Rev. 3 (April 2025)</h4>
<p>NIST Special Publication 800-61 is the US government's main incident handling guide. Revision 2 (2012) described the four-phase life cycle above, which is why it is still everywhere. In April 2025 NIST published <strong>Revision 3</strong>, titled <em>Incident Response Recommendations and Considerations for Cybersecurity Risk Management: A CSF 2.0 Community Profile</em>. It replaces Rev. 2.</p>
<p>The big change is framing. Rev. 3 treats incident response as part of an organization's overall cybersecurity risk management, and it organizes its recommendations around the six Functions of the <strong>NIST Cybersecurity Framework (CSF) 2.0</strong> instead of the old four phases. A "Community Profile" is a CSF term: a set of CSF outcomes selected and explained for a shared purpose, here incident response.</p>
<table>
<tr><th>CSF 2.0 Function</th><th>Role in incident response</th><th>Kestrel example</th></tr>
<tr><td>Govern (GV)</td><td>Strategy, policy, roles and responsibilities, oversight, supply chain risk. Who is accountable for IR and how risk decisions are made.</td><td>The board-approved IR policy names the CISO as owner; the insurer and IR retainer firm are listed as suppliers.</td></tr>
<tr><td>Identify (ID)</td><td>Know your assets and risks, and improve. Its Improvement category is where lessons learned from incidents and exercises land.</td><td>An asset inventory shows which servers hold engineering drawings; tabletop findings become tracked improvements.</td></tr>
<tr><td>Protect (PR)</td><td>Safeguards that reduce the chance and impact of incidents: identity and access control, training, data security, platform security, resilient infrastructure.</td><td>MFA, immutable backups, removing local admin rights.</td></tr>
<tr><td>Detect (DE)</td><td>Continuous monitoring and analysis of adverse events to find possible incidents.</td><td>SIEM correlation, EDR alerts, the SOC triage process.</td></tr>
<tr><td>Respond (RS)</td><td>Incident management, incident analysis, incident response reporting and communication, and incident mitigation.</td><td>Declaring the incident, scoping it, isolating hosts, briefing executives.</td></tr>
<tr><td>Recover (RC)</td><td>Executing the recovery plan and communicating about recovery.</td><td>Restoring the file server from a verified backup and telling staff when shares are back.</td></tr>
</table>
<p>Rev. 3 describes Govern, Identify and Protect as the broad preparation activities that support response, and Detect, Respond and Recover as the activities of handling an incident. It also stresses that improvement is continuous: lessons learned come from every Function, not only from a meeting at the end. The detailed checklists and contact lists of Rev. 2 are no longer in the main document; Rev. 3 is shorter and points to other resources for the details.</p>
<table>
<tr><th>Old life cycle phase</th><th>Where it lives in Rev. 3 thinking</th></tr>
<tr><td>Preparation</td><td>Govern, Identify, Protect</td></tr>
<tr><td>Detection and analysis</td><td>Detect, plus the incident analysis work in Respond</td></tr>
<tr><td>Containment, eradication and recovery</td><td>Respond (mitigation) and Recover</td></tr>
<tr><td>Post-incident activity</td><td>Identify (Improvement), feeding every other Function</td></tr>
</table>
<div class="callout"><strong>Exam tip:</strong> Expect both models. If a question names NIST SP 800-61 Rev. 3 or the CSF Functions, answer with the Function (for example, restoring from backup is Recover; scoping an incident is Respond). If it describes the classic phases, answer with the phase. Do not mix them in one answer.</div>

<h4>Policy, plan, playbook, runbook</h4>
<table>
<tr><th>Document</th><th>Answers</th><th>Owner and level</th></tr>
<tr><td>IR policy</td><td>Why we do IR, who has authority, what must be reported internally.</td><td>Executive approved, short, rarely changes.</td></tr>
<tr><td>IR plan</td><td>How the organization runs any incident: severity levels, roles, escalation, communication, notification, evidence rules.</td><td>CISO or SOC manager; reviewed yearly and after major incidents.</td></tr>
<tr><td>Playbook</td><td>How we handle one incident type (ransomware, business email compromise, insider data theft): decision points, who to call, containment options.</td><td>IR lead; one per common scenario.</td></tr>
<tr><td>Runbook</td><td>Exact steps for one technical task: isolate a host in the EDR console, collect a KAPE package, disable an Entra ID account and revoke sessions.</td><td>Technical teams; very specific.</td></tr>
</table>
<p>A good plan answers the questions people otherwise argue about at 3 a.m.: who is in charge, who may shut down a production system, who talks to the media, who calls the insurer, and whether anyone may contact the attacker.</p>

<h4>Roles on an incident</h4>
<table>
<tr><th>Role</th><th>Responsibility</th></tr>
<tr><td>Incident commander (IC), also called the incident response manager</td><td>Owns the response: sets priorities, assigns tasks, approves containment, runs status calls. The IC coordinates and does not do hands-on analysis, so someone always has the big picture.</td></tr>
<tr><td>Technical lead</td><td>Directs the investigation and containment work: what evidence to collect, which hosts to isolate, what the attacker did.</td></tr>
<tr><td>Scribe</td><td>Keeps the incident log: every decision, action, owner and time. This log becomes the backbone of the report.</td></tr>
<tr><td>Communications (public relations)</td><td>All internal and external messaging: staff notices, customer statements, media. Only this role speaks to the press.</td></tr>
<tr><td>Legal</td><td>Privilege, regulatory and contractual notification decisions, law enforcement contact, insurer coordination, preservation duties.</td></tr>
<tr><td>Human resources</td><td>Any action involving an employee: insider cases, interviews, discipline, employee data exposure.</td></tr>
<tr><td>Executive sponsor</td><td>Business decisions the IR team cannot make alone: shutting down a plant line, paying for outside help, approving public statements.</td></tr>
<tr><td>IT operations</td><td>Carries out changes: firewall rules, account resets, rebuilds, restores.</td></tr>
<tr><td>External parties</td><td>IR retainer firm, cyber insurer and the outside counsel it assigns (often called a breach coach), law enforcement, vendors and managed service providers.</td></tr>
</table>
<p>At Kestrel, the SOC manager Dana Whitfield is incident commander for the most severe incidents, Tier 2 lead Marcus Chen is technical lead, IT ops (Jordan Smith) carries out changes, and CISO Priya Natarajan is executive sponsor and the link to CIO Tom Brennan and the executive team.</p>

<h4>Communication and escalation</h4>
<ul>
<li><strong>Severity drives escalation.</strong> The plan defines severity levels and, for each, who is notified and how fast. Analysts escalate by the plan, not by gut feeling.</li>
<li><strong>Use out-of-band channels.</strong> If the attacker may control email or chat (for example, a compromised domain admin or Microsoft 365 tenant), discuss the incident on a channel they cannot read: a phone bridge, a separate tenant, or personal phones as the plan specifies.</li>
<li><strong>Need to know.</strong> Keep the circle small. Rumors spread fast, an insider could be involved, and a careless message can tip off the attacker.</li>
<li><strong>Regular cadence.</strong> Status updates at fixed times (for example, every two hours for a SEV1) stop executives from interrupting the technical team.</li>
<li><strong>One source of truth.</strong> The incident log and the ticket, not side chats.</li>
</ul>
<p>A simple status update has five parts: what we know, what we do not know yet, what we have done, what we are doing next, and when the next update comes. State facts and confidence levels, not guesses.</p>
<pre class="data">SEV1 status update 3 - 2027-04-06 13:00 CDT
Known:      Shadow copy deletion was blocked on KST-FS-01 at 11:41 CDT. No files encrypted.
Unknown:    How the attacker reached KST-FS-01; whether data left the network.
Done:       KST-FS-01 and KST-ENG-WS-012 isolated; adm_jsmith disabled.
Next:       Memory and disk triage of KST-ENG-WS-012; firewall review for exfiltration.
Next update: 15:00 CDT</pre>

<h4>The first hour: what the SOC does</h4>
<p>Most incidents start as an alert in your queue. The first hour sets up everything that follows, and the SOC owns most of it.</p>
<ol>
<li><strong>Confirm.</strong> Is the activity real and malicious? Check the evidence quickly and honestly. A false SEV1 at 3 a.m. costs trust; a missed one costs far more.</li>
<li><strong>Start the log.</strong> Open the incident ticket and write the first entry with a time zone: what fired, when, on which host, and what you saw. Every later action gets an entry.</li>
<li><strong>Classify and escalate.</strong> Apply the severity table and page the people the plan names for that level. Do not wait until you are sure of everything.</li>
<li><strong>Preserve.</strong> Stop anything that would destroy evidence: a scheduled reimage, a log that is about to roll over, a well-meaning technician about to pull the plug.</li>
<li><strong>Contain what you are allowed to.</strong> Many plans let the on-call analyst isolate a single workstation immediately but require IC approval for servers or accounts. Know your authority before the incident.</li>
<li><strong>Scope.</strong> Search for the same indicators on other hosts: the hash, the C2 address, the account, the command line. One infected host is often the first one found, not the only one.</li>
</ol>
<p>Severity can change. An incident declared SEV2 for one infected laptop becomes SEV1 when you find that the attacker used a domain admin account. Re-check the criteria every time you learn something new, and log the change with its reason.</p>

<h4>Regulatory and contractual notification</h4>
<p>Analysts do not decide whether a breach must be reported. Legal does. But analysts produce the facts that start the clocks, so you must know the clocks exist and record times precisely: when the event was first detected, when it was confirmed as an incident, and when the organization determined that data was affected. A sloppy timeline can cost a company a missed deadline.</p>
<table>
<tr><th>Source of the duty</th><th>Example clock (awareness level)</th></tr>
<tr><td>SEC rules for US public companies</td><td>Disclose a material cybersecurity incident on Form 8-K (Item 1.05) within four business days after determining it is material.</td></tr>
<tr><td>HIPAA (health information)</td><td>Notify affected individuals without unreasonable delay and no later than 60 days after discovering a breach of unsecured protected health information.</td></tr>
<tr><td>GDPR (EU personal data)</td><td>Notify the supervisory authority within 72 hours of becoming aware of a personal data breach, where feasible.</td></tr>
<tr><td>US defense contracts (DFARS 252.204-7012)</td><td>Report cyber incidents affecting covered defense information to the DoD within 72 hours of discovery.</td></tr>
<tr><td>State breach laws</td><td>Every US state has one; Missouri's (RSMo 407.1500) requires notice to affected residents without unreasonable delay.</td></tr>
<tr><td>Contracts and insurance</td><td>Customer contracts, card brand rules (PCI DSS), and cyber insurance policies often set their own notice windows, sometimes shorter than any law.</td></tr>
</table>
<p>The cyber insurance policy is the one people forget. Many policies require notice within a short window and require the insured to use the insurer's approved counsel and IR firms. Calling your own vendor first can put coverage at risk. That is why Kestrel's plan routes the first external call through General Counsel.</p>

<h4>Law enforcement</h4>
<p>Ransomware, extortion, intrusions by nation-state actors, and fraud are crimes. In the US the usual contacts are the local FBI field office, the FBI's Internet Crime Complaint Center (IC3), CISA for incident reporting and assistance, and the Secret Service for some financial crimes.</p>
<ul>
<li><strong>Benefits:</strong> intelligence on the actor, indicators from other victims, sometimes decryption keys, and help checking whether a ransom payment could go to a sanctioned party (US Treasury OFAC sanctions can make a payment illegal).</li>
<li><strong>Concerns:</strong> fear of losing control of the investigation or of publicity. In practice agencies try to minimize disruption, but the decision belongs to leadership and legal, never to an individual analyst.</li>
<li><strong>What analysts do:</strong> handle evidence so it would hold up in court: chain of custody, hashes, write blockers, notes. You will learn those tomorrow.</li>
</ul>

<h4>Tabletop exercises</h4>
<p>A <strong>tabletop exercise</strong> is a discussion-based rehearsal. Decision makers sit around a table (or a video call), a facilitator presents a scenario, and the group talks through what they would do, using the real plan. Nothing is touched in production. A <strong>functional exercise</strong> tests a specific capability hands-on (for example, actually restoring a server from backup), and a <strong>full-scale exercise</strong> runs the response for real across teams.</p>
<ul>
<li><strong>Injects</strong> are new pieces of information released over time: "At 07:15 a reporter calls the main line." Each inject forces a decision.</li>
<li><strong>Roles:</strong> the facilitator runs the clock and injects; players make decisions in their real roles; evaluators or observers note gaps; a scribe records decisions.</li>
<li><strong>Hot wash:</strong> a short debrief right after the exercise while memories are fresh.</li>
<li><strong>After-action report (AAR):</strong> what went well, what failed, and an improvement plan with owners and dates.</li>
</ul>
<p>Good tabletops have a clear objective ("can we make the restore decision without the backup admin present?"), injects that hit known weak spots, and fixed expected answers taken from the plan so gaps are obvious. If players keep saying "we would figure it out," the plan has a gap. Today's lab runs a tabletop with fixed answers in Kestrel Case Manager: you sit in the SOC seat, the plan sections are tasks in the exercise case, and each inject arrives as an alert that you answer from Kestrel's plan.</p>
<div class="callout"><strong>Analyst tip:</strong> In a tabletop, the most valuable finding is a question nobody can answer. "Who can approve shutting down the ERP server?" with silence in the room is worth more than ten correct answers.</div>
` },
      lab: {
        title: 'IR desk queue, then the ransomware tabletop in the Case Manager',
        intro: `<p>Monday 2027-04-05, 07:00 CDT. You start the week on the IR desk. Ten tickets are waiting in the <strong>w13-queue</strong> set of the SOC Console. Several of them are not about malware at all: they are about evidence, legal holds, deadlines and who is allowed to do what. Each ticket has <strong>Investigate</strong> buttons that open the hosts in Kestrel EDR, the evidence on the forensic workstation in Kestrel Terminal, or the open cases in Kestrel Case Manager. Look before you decide.</p>
<p>At 09:00 the tabletop exercise TTX-2027-Q2 starts. It runs as case #41 in Kestrel Case Manager: the Kestrel IR plan v4.2 sections are its first tasks, and the facilitator releases six injects into the Case Manager alert queue. Nothing in the exercise happened. The plan, not your instinct, decides every answer. The exercise clock is Saturday 2027-04-03 in CDT (UTC-5).</p>`,
        console: 'w13-queue',
        tools: [
          { id: 'cases', scenario: 'w13-tabletop', label: 'Open the IR desk and tabletop in Kestrel Case Manager' },
          { id: 'edr', scenario: 'w13-ir-desk', label: 'Open the IR desk hosts in Kestrel EDR' },
          { id: 'terminal', scenario: 'w13-evidence', label: 'Open the forensic workstation in Kestrel Terminal' }
        ],
        steps: [
          { text: 'Open the SOC Console and read the whole w13-queue before you open a ticket. Note which tickets involve evidence, a legal hold or a server.', min: 3 },
          { text: 'Work KST-13101 and KST-13102 in Kestrel EDR: compare the process trees, the files each process wrote and the detections before you choose a disposition.', min: 10 },
          { text: 'Work KST-13103: open case #38 in the Case Manager and read its evidence and legal hold tasks before you decide what to do with the queued wipe.', min: 5 },
          { text: 'Work KST-13104 and KST-13105 on the forensic workstation: hash the evidence yourself with Get-FileHash, then read the job log, the custody form, the transfer log and the badge log.', min: 10 },
          { text: 'Work KST-13106 to KST-13110. Use the EDR links for 13107 to 13109 and the case #36 tasks for 13108, and check what each pivot says about authority and deadlines.', min: 17 },
          { text: 'In the Case Manager, open case #41, assign it to yourself, start it, and open each of the seven IR plan v4.2 tasks to read the plan.', min: 8 },
          { text: 'Merge injects TTX-1 to TTX-3 into case #41. For each, log your decision on the matching Inject task, cite the plan section, mark it completed, and answer tasks 1 to 3.', min: 8 },
          { text: 'Merge TTX-4 to TTX-6. Work out the earliest deadline, the restore point and the review date, log them with the plan section, and answer tasks 4 to 7.', min: 10 },
          { text: 'Add the injects and your decisions to the case timeline in UTC, log three plan gaps on the Hot wash task, and open the Report view.', min: 4 }
        ],
        tasks: [
          { q: 'Inject 1: what severity does the plan assign? (for example SEV2)', accept: ['SEV1', 'sev 1', 'sev-1', '1', 'sev1 critical', 'critical'], hint: 'Case #41, task "Section 3: Severity levels". One criterion is enough.', explain: 'Shadow copy deletion followed by mass renaming to a new extension is ransomware behavior, and ransomware on any system is a SEV1 criterion. A domain admin account is also involved, which is a second SEV1 criterion.' },
          { q: 'Inject 2: the plan forbids powering off. Which EDR action does it require instead?', accept: ['EDR network containment', 'network containment', 'host isolation', 'isolation', 'isolate', 'isolate the host', 'network isolation', 'edr isolation', 'contain', 'containment'], hint: 'Task "Section 6: Containment rules", rule 6.1.', explain: 'The plan requires EDR network containment (host isolation). It stops the host talking to the network, which stops encryption of other systems over SMB, while keeping memory intact and the EDR connection alive for remote response. Pulling power destroys volatile evidence such as running processes, network connections and possibly encryption keys in memory.' },
          { q: 'Inject 3: who is the incident commander for this incident? (name)', accept: ['Dana Whitfield', 'dana', 'whitfield', 'soc manager', 'the soc manager'], hint: 'Task "Section 4: Roles", the SEV1 assignment.', explain: 'For a SEV1 the plan names the SOC manager, Dana Whitfield, as incident commander. Marcus Chen is IC only for SEV2; at SEV1 he is technical lead. The reporter goes to the Director of Corporate Communications, the only role allowed to speak to news media.' },
          { q: 'Inject 4: which external party has the earliest notification deadline that applies?', accept: ['Cyber insurer', 'cyber insurer (claims hotline)', 'insurer', 'the insurer', 'cyber insurance', 'insurance', 'insurance carrier', 'cyber insurer claims hotline', 'claims hotline', 'cyber insurance carrier'], hint: 'Task "Section 7: External notification". Only some rows apply to what is known in TTX-4.', explain: 'The cyber insurer must be notified within 24 hours of SEV1 declaration. The DoD clock is 72 hours and only applies if covered defense information is affected; the FBI row is a 48-hour decision; customers have 5 business days and only if their data is affected.' },
          { q: 'Inject 4: by what date and time (CDT) must that notification be made? Format: YYYY-MM-DD HH:MM', accept: ['2027-04-04 02:40', '2027-04-04 0240', '2027-04-04 02:40 cdt', '04/04/2027 02:40', '4/4/2027 02:40', '2027-04-04t02:40', 'sunday 02:40', '2027-04-04 2:40'], hint: 'TTX-3 gives the SEV1 declaration time. Add 24 hours.', explain: 'SEV1 was declared Saturday 2027-04-03 at 02:40 CDT, so the 24-hour insurer deadline is Sunday 2027-04-04 at 02:40 CDT. The clock starts at declaration (02:40), not at the first alert (02:10), because that is what the plan says. Other clocks start at discovery, which is why your timeline must record both times.' },
          { q: 'Inject 5: which backup set is the newest one the plan allows you to restore KST-FS-01 from?', accept: ['BKP-0401-2300', 'bkp 0401 2300', 'bkp0401-2300', 'bkp-0401'], hint: 'Task "Section 8: Recovery": immutable, and the job must have completed before 2027-04-02 23:48 CDT.', explain: 'BKP-0402-2300 is immutable and verified, but its job completed at 00:12 on 04-03, after the attacker logged on at 23:48 on 04-02, so it may contain attacker changes. BKP-0402-1200 was a shadow copy and was deleted. BKP-0401-2300 completed at 23:38 on 04-01, before any attacker activity, and is the newest eligible set. The cost is about one business day of Finance changes, which is a business decision to communicate, not a reason to break the rule.' },
          { q: 'Inject 6: what is the latest date the lessons-learned review can be held? Format: YYYY-MM-DD', accept: ['2027-04-30', '04/30/2027', '4/30/2027', 'april 30, 2027', 'april 30 2027', 'april 30', '30 april 2027', 'friday 2027-04-30'], hint: 'Task "Section 9: Post-incident". Count 10 business days starting Monday 2027-04-19.', explain: 'Closure is Friday 2027-04-16. Business days 1 to 5 are Monday 04-19 to Friday 04-23, and days 6 to 10 are Monday 04-26 to Friday 04-30. The review must happen by Friday 2027-04-30.' }
        ]
      },
      check: { questions: [
        { q: 'An analyst confirms that an EDR alert for credential dumping on a finance laptop is a true positive. Under the classic IR life cycle, what should happen NEXT?', options: ['Reimage the laptop now from the gold image so the user can return to work', 'Schedule the lessons-learned meeting while the details are still fresh', 'Contain the laptop with EDR network isolation while scoping continues', 'Email all employees a warning about credential theft before scoping begins'], answer: 2, explain: 'After confirmation, the priority is to limit damage while you scope: containment. Reimaging is eradication and recovery, and doing it now destroys evidence and may leave other compromised hosts untouched. Lessons learned comes last. A company-wide email could tip off the attacker.' },
        { q: 'An EDR alert fires for an encoded PowerShell command on a sales laptop. The analyst decodes it and confirms it downloads a known loader. Nobody has ranked the event, scoped other hosts or isolated anything yet. Using the SOC workflow names, which phase is the analyst in?', options: ['Detection', 'Triage', 'Investigation', 'Response'], answer: 0, explain: 'Spotting the activity and confirming it is malicious is detection. Triage would rank and classify the confirmed event, investigation would scope other hosts and accounts, and response would contain it. None of those has started.' },
        { q: 'Which statement BEST describes how NIST SP 800-61 Rev. 3 organizes incident response recommendations?', options: ['Around the six NIST CSF 2.0 Functions: Govern, Identify, Protect, Detect, Respond, Recover', 'Around the four phases: preparation; detection and analysis; containment, eradication and recovery; post-incident activity', 'Around the seven stages of the Cyber Kill Chain', 'Around the 15 MITRE ATT&CK tactics'], answer: 0, explain: 'Rev. 3 (April 2025) is a CSF 2.0 Community Profile and maps incident response to the six CSF 2.0 Functions. The four-phase cycle is from Rev. 2 and is still widely used in plans and on the exam, but it is not how Rev. 3 is structured.' },
        { q: 'During a SEV1, the CIO keeps messaging the technical lead for updates, slowing the investigation. Which plan element BEST prevents this?', options: ['A shared host isolation runbook the CIO can follow step by step', 'Extra analysts so one can answer executive questions full time', 'Removing the CIO from the escalation list until the incident closes', 'A fixed status update cadence run by the incident commander'], answer: 3, explain: 'Scheduled status updates from the IC give executives predictable information and protect the technical team. Removing the CIO from escalation would hide a SEV1 from leadership.' },
        { q: 'An attacker is believed to have domain admin rights and access to the company Microsoft 365 tenant. How should the IR team coordinate?', options: ['On the normal corporate Teams channel, marked confidential and restricted', 'On an out-of-band channel the attacker cannot reach, as named in the plan', 'Over corporate email with S/MIME encryption enabled for every message', 'In comments on the SIEM ticket, restricted to the IR group'], answer: 1, explain: 'With domain admin and tenant access the attacker may read email and chat, including "confidential" channels. Out-of-band communication avoids tipping them off.' },
        { q: 'A cyber insurance policy requires notice within 24 hours and the use of approved vendors. A manager wants to call the company\'s favorite IR firm right away. What is the BEST course?', options: ['Have General Counsel notify the insurer and use the panel firms it assigns', 'Call the favorite IR firm now and tell the insurer once it has scoped the incident', 'Wait until the investigation is complete so the insurer gets an accurate report', 'Let the SOC analyst on shift choose the IR firm, since they know the environment'], answer: 0, explain: 'Policies often require notice and approved vendors; ignoring them can put coverage at risk. Legal owns external notifications. Waiting would miss the 24-hour window.' },
        { q: 'Which document gives the exact console steps to disable an Entra ID account and revoke its sessions?', options: ['IR policy', 'IR plan', 'Runbook', 'Playbook'], answer: 2, explain: 'A runbook gives step-by-step technical instructions for one task. A playbook covers decisions for an incident type; the plan covers how all incidents are run.' },
        { q: 'A facilitator walks executives through a ransomware scenario in a conference room, releasing new information every 15 minutes. No systems are touched. What type of exercise is this?', options: ['Full-scale exercise', 'Tabletop exercise', 'Functional exercise', 'Penetration test'], answer: 1, explain: 'Discussion-based, scenario-driven, with injects and no live systems: a tabletop. A functional exercise would test a capability hands-on, such as an actual restore.' },
        { q: 'Kestrel discovers a ransomware gang\'s note demanding payment. Leadership asks whether to involve law enforcement. Which is a real benefit of contacting the FBI?', options: ['The FBI takes over the investigation and runs the company\'s recovery for it', 'Reporting to law enforcement satisfies the state and regulator notification duties', 'The FBI can obtain a court order that stops the gang from publishing the data', 'Agents may share other victims\' indicators and advise on sanctions risk of paying'], answer: 3, explain: 'Agencies can share intelligence and indicators, sometimes keys, and help assess whether a payment could reach a sanctioned party. They do not run your recovery, do not remove notification duties, and cannot guarantee data will not be leaked.' },
        { q: 'Under NIST SP 800-61 Rev. 3, where do lessons learned from an incident primarily feed?', options: ['Only into the Recover Function, as part of updating recovery plans after restoration', 'Only into the Respond Function, where incident analysis outcomes are documented', 'Only into the IR policy, which is reviewed and re-approved every five years', 'Into Identify\'s Improvement category, which informs changes across all Functions'], answer: 3, explain: 'In CSF 2.0, Improvement is a category of Identify, and Rev. 3 stresses that improvements identified from incidents and exercises inform every Function, continuously.' },
        { q: 'An analyst writes the incident timeline and records only "found it Saturday morning." Why is this a problem for legal?', options: ['Notification clocks run from specific moments such as discovery, so vague times risk missed deadlines', 'Incidents discovered on a weekend are not reportable until the next business day begins', 'Legal cannot rely on timelines written by analysts, only on those from the outside IR firm', 'Regulators reject any timeline entry that does not include the analyst\'s employee ID'], answer: 0, explain: 'Many duties run from discovery, awareness or determination. Precise, time-zoned entries let counsel calculate deadlines and defend the organization\'s timing later.' }
      ] },
      submit: {
        prompt: 'Write the after-action memo for today\'s tabletop, addressed to Dana Whitfield, using the Report view of case #41. Include: (1) a two-sentence summary of the scenario; (2) the decisions the plan answered clearly, citing plan sections; (3) at least three gaps the injects exposed (decisions nobody owns, missing contacts, unclear rules), each with a recommended fix and an owner; (4) one change you would make to the next tabletop so it tests a weak spot harder.',
        minWords: 220,
        rubric: ['Summarizes the scenario accurately and cites plan sections for answered decisions', 'Identifies at least three real gaps, each with a specific fix and a named owner', 'Uses correct IR vocabulary (phases or CSF Functions, roles, injects, AAR)', 'Recommends a concrete improvement to the next exercise']
      }
    },
    {
      n: 2,
      title: 'Evidence and memory forensics',
      summary: 'Audit chain of custody and hashes, then find an injected process with Volatility 3 in Kestrel Terminal.',
      learn: { html: `
<p>Incident response asks "how do we stop this?" Digital forensics asks "what exactly happened, and can we prove it?" In a SOC the two blend into <strong>triage forensics</strong>: collecting just enough evidence, quickly and correctly, to answer the investigation's questions without destroying anything a court, a regulator or an insurer might need later. You may never testify, but you should handle every piece of evidence as if you will.</p>

<h4>Order of volatility (RFC 3227)</h4>
<div class="lesson-video" data-video="w13d2-volatility-memory"></div>
<p>RFC 3227, <em>Guidelines for Evidence Collection and Archiving</em> (2002), says to collect evidence from the most volatile to the least volatile, because volatile evidence disappears first. Its order is:</p>
<ol>
<li>Registers and cache</li>
<li>Routing table, ARP cache, process table, kernel statistics, memory</li>
<li>Temporary file systems</li>
<li>Disk</li>
<li>Remote logging and monitoring data relevant to the system</li>
<li>Physical configuration and network topology</li>
<li>Archival media</li>
</ol>
<p>In practice, a SOC analyst cannot capture CPU registers, so the order becomes: memory (with running processes and network connections) first, then fast-changing disk artifacts, then a full disk image, then remote logs (which are usually safe in the SIEM, but check retention), then backups and archives.</p>
<p>RFC 3227 adds rules that still hold: do not trust programs on the compromised system (use your own trusted tools), minimize changes to the system, record every action with the time, and do not shut down until collection is done. Powering off loses memory; pulling the plug may also leave an encrypted disk unreadable.</p>
<div class="callout"><strong>Exam tip:</strong> If a question lists evidence types and asks which to collect FIRST, pick the most volatile: memory or running processes before disk, disk before logs on a remote server, and archival backups last.</div>

<h4>Live response and encrypted disks</h4>
<p><strong>Live response</strong> means collecting from a running system, usually through the EDR agent. It preserves memory and lets you collect locked files. Its cost is footprint: every tool you run changes the system a little, and that is why you document each command. A <strong>dead-box</strong> (offline) acquisition images a powered-off disk and changes nothing, but loses everything in memory.</p>
<p>Full-disk encryption changes the calculation. If a laptop with BitLocker is powered off and you do not have the recovery key, a disk image is just encrypted noise. Before shutting down an encrypted system, confirm you can retrieve the recovery key (from Active Directory, Entra ID or the management console), or image the running system while the volume is unlocked.</p>

<h4>Chain of custody</h4>
<p><strong>Chain of custody</strong> is the documented, unbroken record of who had a piece of evidence, when, where, and why, from collection to final disposition. If the chain breaks, the other side can argue the evidence was altered, and it may be excluded or given less weight. A typical form records:</p>
<table>
<tr><th>Field</th><th>Why it matters</th></tr>
<tr><td>Case number and item number</td><td>Ties every item to one case and lets reports refer to "item 03".</td></tr>
<tr><td>Description</td><td>Make, model, serial number, capacity, or file name and size, so the item cannot be confused with another.</td></tr>
<tr><td>Collected by, date, time and time zone</td><td>Who collected it and exactly when. A time without a zone is ambiguous by five or six hours at Kestrel.</td></tr>
<tr><td>Location collected</td><td>Building, room, host name, or EDR session ID.</td></tr>
<tr><td>Acquisition method and tool</td><td>FTK Imager 4.x with a hardware write blocker; WinPmem via EDR live response.</td></tr>
<tr><td>Hash value and algorithm</td><td>Proves the evidence has not changed since acquisition.</td></tr>
<tr><td>Transfer log</td><td>Each handoff: date and time, released by, received by, purpose, and both signatures.</td></tr>
<tr><td>Storage location</td><td>Evidence locker or secure share, with access control.</td></tr>
</table>
<p>The transfer log must read like a relay: the person who receives in one row is the person who releases in the next row for that item. Times must move forward. A missing signature, a gap in possession, or a time that goes backwards is a break you must explain in writing.</p>

<h4>Hashing</h4>
<p>A <strong>cryptographic hash</strong> is a fixed-length fingerprint of data. Change one bit and the hash changes completely. You hash evidence at acquisition and again at every transfer and before analysis; if the values match, the evidence is unchanged.</p>
<ul>
<li><strong>SHA-256</strong> produces 256 bits, written as 64 hexadecimal characters. It is the current standard for evidence.</li>
<li><strong>SHA-1</strong> (40 hex characters) and <strong>MD5</strong> (32 hex characters) are older. Both have practical collision attacks, so they should not be the only hash recorded. Many forensic tools still compute them alongside SHA-256 for compatibility.</li>
<li>Commands: <code>Get-FileHash .\\item01.raw</code> in PowerShell (SHA-256 is the default), <code>certutil -hashfile item01.raw SHA256</code> on Windows, <code>sha256sum item01.raw</code> on Linux.</li>
</ul>
<p>A quick sanity check that catches real mistakes: count the characters. A "SHA-256" field holding 40 characters is really a SHA-1 value, or a truncated copy and paste.</p>

<h4>Write blockers</h4>
<p>Simply connecting a disk to a Windows machine changes it: the OS may update timestamps, write to journals, or create system folders. A <strong>write blocker</strong> sits between the evidence drive and the forensic workstation and allows reads but blocks all writes. <strong>Hardware write blockers</strong> are dedicated bridges for SATA, NVMe or USB drives and are the court-accepted standard. <strong>Software write blockers</strong> (for example, a registry setting that makes USB storage read-only) are weaker and should be validated before use. Write blockers apply to physical media; memory captures and live collections are documented as "N/A, live acquisition" instead.</p>

<h4>Legal hold and preservation</h4>
<p>A <strong>legal hold</strong> (litigation hold) is an instruction from counsel to preserve all information relevant to a matter and to suspend normal deletion. When an incident may lead to lawsuits, regulatory action or an insurance claim, preservation starts immediately:</p>
<ul>
<li>Extend retention on logs that would otherwise roll over: SIEM indexes, firewall logs, Microsoft 365 audit logs, EDR telemetry.</li>
<li>Place affected mailboxes on hold; stop automated reimaging and account cleanup scripts for affected users and hosts.</li>
<li>Snapshot cloud virtual machines and disks before anyone "fixes" them.</li>
<li>Keep the original evidence untouched; work only on verified copies.</li>
</ul>
<p>Destroying relevant evidence after a duty to preserve exists is called <strong>spoliation</strong>, and it can lead to court sanctions even if the destruction was accidental. A help desk technician reimaging a compromised laptop "to get the user working again" is the classic example.</p>

<h4>Forensic imaging with FTK Imager</h4>
<p>A <strong>forensic image</strong> is a bit-for-bit copy of a storage device, including deleted files and unallocated space. A <strong>logical</strong> or <strong>triage</strong> collection copies only selected files (event logs, registry hives, $MFT), which is faster and often enough for the SOC.</p>
<p><strong>FTK Imager</strong> is a free Windows imaging tool. The workflow: connect the drive through a write blocker, choose <em>File, Create Disk Image</em>, select <em>Physical Drive</em> as the source, choose an image type, fill in the case information (case number, evidence number, description, examiner, notes), choose the destination and fragment size, and leave "Verify images after they are created" checked. When it finishes, FTK Imager writes a summary text file with the MD5 and SHA-1 hashes it computed and whether verification matched. Record a SHA-256 of the image files too. FTK Imager can also mount images read-only, export files, and capture memory from a live system.</p>
<table>
<tr><th>Feature</th><th>Raw (dd)</th><th>E01 (Expert Witness / EnCase format)</th></tr>
<tr><td>Contents</td><td>Exact byte stream, nothing added</td><td>The data plus case metadata (examiner, case number, notes)</td></tr>
<tr><td>Compression</td><td>None; image is as large as the drive</td><td>Optional; much smaller for mostly empty drives</td></tr>
<tr><td>Integrity</td><td>Hash computed separately</td><td>Built-in checksums per block plus a stored hash of the data</td></tr>
<tr><td>Compatibility</td><td>Any tool can read it</td><td>Supported by all major forensic tools (Autopsy, X-Ways, EnCase, FTK)</td></tr>
<tr><td>Typical use</td><td>Memory images, tools that need raw input</td><td>Disk images for cases that may go to court</td></tr>
</table>
<p>Once imaged, analysts examine the copy, never the original. <strong>Autopsy</strong>, the free graphical front end to The Sleuth Kit, opens raw and E01 images and offers file system browsing, keyword search, hash lookups, recovered deleted files, web history and a timeline view.</p>

<h4>Memory acquisition</h4>
<p>Some evidence exists only in RAM: running and recently exited processes, injected code that never touched disk, network connections, decrypted strings, command history, and sometimes encryption keys. Tools for capture include WinPmem, DumpIt, Magnet RAM Capture, FTK Imager's "Capture Memory", and EDR live response on Windows, and LiME or AVML on Linux. For virtual machines, a snapshot or suspended state file (such as VMware .vmem) contains memory. Windows also leaves partial memory on disk in <code>hiberfil.sys</code>, <code>pagefile.sys</code> and crash dumps.</p>
<ul>
<li>Write the image to external media or a network share when you can. Writing to the suspect disk overwrites unallocated space, which may hold deleted evidence.</li>
<li>Your acquisition tool will appear in the memory image as a process. Note its name and PID so nobody mistakes it for malware.</li>
<li>Hash the image as soon as it is written and record it on the custody form.</li>
</ul>

<h4>Volatility 3</h4>
<p><strong>Volatility 3</strong> is the open-source standard for memory analysis, written in Python. Unlike Volatility 2, it does not need you to pick a "profile"; it identifies the Windows version and uses <strong>symbol tables</strong>, downloading Microsoft symbols when needed. The command form is <code>vol -f &lt;image&gt; &lt;plugin&gt; [options]</code>. Start with <code>windows.info</code> to confirm the OS build and capture time. Add <code>-r csv</code> or <code>-r json</code> to get machine-readable output.</p>
<table>
<tr><th>Plugin</th><th>What it shows</th><th>How it helps</th></tr>
<tr><td>windows.pslist</td><td>Processes, by walking the kernel's active process list</td><td>The baseline list: PIDs, parents, start times, session.</td></tr>
<tr><td>windows.pstree</td><td>The same processes as a parent-child tree</td><td>Spot wrong parents at a glance.</td></tr>
<tr><td>windows.psscan</td><td>Processes found by scanning memory for process structures</td><td>Finds exited processes and processes unlinked from the list (a rootkit trick). Compare with pslist.</td></tr>
<tr><td>windows.cmdline</td><td>Command line of each running process</td><td>Shows arguments, paths and loaded DLLs passed on the command line.</td></tr>
<tr><td>windows.netscan</td><td>TCP and UDP endpoints with owning PID</td><td>Ties a remote IP to a process.</td></tr>
<tr><td>windows.malfind</td><td>Memory regions that are executable and writable and not backed by a file</td><td>The classic sign of injected code.</td></tr>
<tr><td>windows.dlllist</td><td>DLLs loaded by each process, with paths</td><td>DLLs from user-writable folders such as ProgramData or Temp.</td></tr>
<tr><td>windows.handles</td><td>Open handles: files, registry keys, mutexes</td><td>Mutex names and files a malware process holds open.</td></tr>
<tr><td>windows.svcscan</td><td>Windows services from the service control manager</td><td>Malicious services and their binary paths.</td></tr>
</table>
<p>Useful options: <code>--pid 4128</code> limits most plugins to one process, and <code>--dump</code> on plugins such as <code>windows.pslist</code> and <code>windows.malfind</code> writes the process image or the suspicious region to disk so you can hash it and scan it.</p>
<p>One quirk: process names come from a kernel field that holds at most 14 characters, so long names are cut off. <code>SearchIndexer.exe</code> appears as <code>SearchIndexer.</code> and <code>winpmem_mini_x64_rc2.exe</code> as <code>winpmem_mini_x</code>. Use <code>windows.cmdline</code> or <code>windows.dlllist</code> for the full path of a running process.</p>

<h4>Know normal to find evil</h4>
<table>
<tr><th>Process</th><th>Normal parent</th><th>Normal traits</th></tr>
<tr><td>smss.exe</td><td>System (4)</td><td>One instance in the list; it starts per-session copies that exit.</td></tr>
<tr><td>csrss.exe, wininit.exe, winlogon.exe</td><td>An smss.exe instance that has exited</td><td>Parent PID not found in pslist is normal for these three.</td></tr>
<tr><td>services.exe, lsass.exe</td><td>wininit.exe</td><td>Exactly one of each, session 0.</td></tr>
<tr><td>svchost.exe</td><td>services.exe</td><td>Always started with <code>-k &lt;group&gt;</code>, path <code>C:\\Windows\\System32</code>, session 0 for system services.</td></tr>
<tr><td>explorer.exe</td><td>userinit.exe, which exits</td><td>One per logged-on user, parent usually missing.</td></tr>
<tr><td>rundll32.exe</td><td>The program that called it</td><td>Its command line names the DLL and export it runs. A DLL in ProgramData, Temp or a user folder deserves a look.</td></tr>
</table>
<p>Attackers rely on these names looking normal. An <code>svchost.exe</code> whose parent is not services.exe, that has no <code>-k</code> argument, or that runs in a user session, is not a real service host. That pattern is typical of <strong>process hollowing</strong> (ATT&amp;CK T1055.012): the malware starts a legitimate program suspended, replaces its code in memory, and resumes it, so the process looks trusted in a task list.</p>

<h4>How malfind decides something is suspicious</h4>
<p>Windows tracks each process's memory regions in a tree of <strong>virtual address descriptors (VADs)</strong>. Normal executable code is mapped from a file on disk (an image), and is rarely writable. <code>windows.malfind</code> reports regions that are private (not file-backed), committed, and marked executable, typically <code>PAGE_EXECUTE_READWRITE</code>. It prints a hex dump and disassembly of the start of each region. Two things to look for:</p>
<ul>
<li><strong>An MZ header</strong> (bytes <code>4d 5a</code>) at the start of the region: a whole PE file was written into memory, which is how injected DLLs and hollowed processes look.</li>
<li><strong>Shellcode</strong>: real instructions at the start of the region, often setting up a stack or resolving APIs.</li>
</ul>
<p>Malfind has false positives. Just-in-time (JIT) compilers in browsers, .NET applications and some security products legitimately create executable, writable memory. A region full of zeros inside <code>msedge.exe</code> is usually JIT space; an MZ header inside <code>svchost.exe</code> is not. Always confirm with a second view: the parent, the command line, network connections, and a dump of the region scanned with antivirus or YARA.</p>

<h4>A memory triage workflow</h4>
<ol>
<li><code>windows.info</code>: confirm the image is valid and note the capture time.</li>
<li><code>windows.pstree</code>: read the tree top to bottom. Mark processes with an unusual parent, path, session or start time near the incident.</li>
<li><code>windows.psscan</code>: find exited processes. A parent PID missing from pslist often turns up here.</li>
<li><code>windows.cmdline</code> on the suspects: arguments and paths.</li>
<li><code>windows.netscan</code>: which suspect PIDs talk to which remote IPs.</li>
<li><code>windows.malfind --pid &lt;suspect&gt;</code>, then <code>--dump</code> and hash the output.</li>
<li><code>windows.dlllist</code>, <code>windows.handles</code> and <code>windows.svcscan</code> to find persistence and supporting files.</li>
<li>Pivot to disk and logs: the DLL path, the parent's file, the remote IP in firewall logs.</li>
</ol>
<h4>Common evidence mistakes</h4>
<ul>
<li><strong>Running antivirus first.</strong> A full scan can quarantine the very file you need and changes access times across the disk. Collect first, then scan a copy.</li>
<li><strong>Logging on interactively with a domain admin account</strong> to investigate. If the attacker has a credential-theft tool running, you just handed them the keys. Use the EDR console or a dedicated, limited IR account.</li>
<li><strong>Copying files with Explorer.</strong> It changes timestamps on the destination and misses locked files. Use a forensic collector (KAPE, the EDR) that preserves metadata.</li>
<li><strong>Times without zones.</strong> Write UTC in technical notes and convert for executives. Kestrel is UTC-6 in winter and UTC-5 from mid-March, so the same event can look like it happened at two different hours.</li>
<li><strong>Analyzing the original.</strong> Work on a verified copy and keep the original sealed.</li>
</ul>
<div class="callout"><strong>Analyst tip:</strong> Write down each finding with its plugin and the exact values (PID, address, IP). Memory findings are hard for others to reproduce, so your notes are part of the evidence.</div>
` },
      lab: {
        title: 'Custody audit and an injected process, on the forensic workstation',
        intro: `<p>Wednesday 2027-04-07, 09:30 CDT. Yesterday, Tuesday 2027-04-06 at 11:41 CDT (16:41 UTC), the EDR blocked a shadow copy deletion on the file server KST-FS-01, and the trail led to the engineering desktop KST-ENG-WS-012 (user <code>anovak</code>, IP 10.10.30.42). Before isolating that desktop, Marcus Chen captured its memory with WinPmem through EDR live response at 16:47 UTC. This is case KST-IR-2027-0406-01, which you will follow for the rest of the week.</p>
<p>Open the offline forensic workstation KST-IT-WS-014 in Kestrel Terminal. The case folder holds the memory image (item 01), the KAPE container (item 02), and the chain of custody form and transfer log as CSV files. You have two jobs: audit the custody records and hashes (they contain several errors), then analyze the memory image with Volatility 3 and identify the injected process. All Volatility times are UTC; the workstation shows file times in CDT.</p>`,
        tools: [{ id: 'terminal', scenario: 'w13-vol', label: 'Open KST-IT-WS-014 in Kestrel Terminal' }],
        steps: [
          { text: 'Open the terminal, cd to C:\\Cases\\KST-IR-2027-0406-01, read README.txt and list every file with Get-ChildItem -Recurse.', min: 4 },
          { text: 'Read custody-form.csv and transfer-log.csv with Import-Csv. Check that each receiver releases next, that times move forward, the write-blocker column, and the length of every hash value ($_.SHA256AtAcquisition.Length). Answer tasks 1 to 4.', min: 10 },
          { text: 'Hash both evidence files with Get-FileHash, once with the default and once with -Algorithm SHA1, and compare with the form. Answer task 5.', min: 6 },
          { text: 'Run windows.info, windows.pstree and windows.psscan. Mark every process whose parent, session or arguments break the normal patterns from the lesson. Answer tasks 6, 7 and 10.', min: 12 },
          { text: 'Run windows.cmdline, windows.netscan and windows.malfind, narrowing with --pid or Select-String. Decide which malfind hit is a likely false positive and why. Answer tasks 8 and 9.', min: 10 },
          { text: 'cd into work, dump the suspicious region with windows.malfind --pid and --dump, hash the .dmp file with Get-FileHash, and answer task 11.', min: 6 },
          { text: 'Write a five-line memory findings note: injected PID, parent chain, evidence of injection, remote IP, and the file on disk to collect next.', min: 7 }
        ],
        tasks: [
          { q: 'Custody log: which transfer row number shows a break in custody (the releaser is not the person who last received the items)?', accept: ['3', 'row 3', 'three', '#3'], hint: 'For items 01 and 02, follow the receiver of each row to the releaser of the next row.', explain: 'Row 2 hands items 01 and 02 to Marcus Chen (and his signature is blank), but row 3 has Jordan Smith releasing them. Either an undocumented handoff to Jordan happened, or the entry is wrong. Both are breaks that must be explained in writing.' },
          { q: 'Custody log: which transfer row has a time that is impossible given the row before it for the same item?', accept: ['5', 'row 5', 'five', '#5'], hint: 'Item 03 was received by Marcus Chen in row 4.', explain: 'Marcus Chen received item 03 at 14:05 UTC (row 4) but row 5 shows him releasing it at 13:55 UTC, ten minutes before he had it. Times for an item must move forward.' },
          { q: 'Which item number has a value in its SHA-256 field that is the wrong length for SHA-256?', accept: ['02', '2', 'item 02', 'item 2', 'two'], hint: 'SHA-256 is 64 hexadecimal characters. Measure each value with .Length.', explain: 'Item 02\'s value has 40 hex characters, which is the length of a SHA-1 hash, not SHA-256 (64). The verification value is the same wrong length, so the error was carried forward.' },
          { q: 'Which item number was acquired without the write blocker it needed?', accept: ['03', '3', 'item 03', 'item 3', 'three'], hint: 'Write blockers apply to physical media, not to live memory or live logical collection.', explain: 'Item 03 is a physical SSD imaged with FTK Imager, and its write blocker field says "None". Items 01 and 02 are live collections, where "N/A" is correct. Item 03 also lacks a time zone on its collection time.' },
          { q: 'Hash item 02 (KST-ENG-WS-012_triage.vhdx) yourself. What are the first 8 hex characters of its real SHA-256?', accept: ['a41c7e9f', 'a41c7e9f2b05d836e1f4a9c2b7d05e38f6a1c4e9b2d7f0a3c5e8b1d4f7a0c2e6'], hint: 'Get-FileHash uses SHA-256 by default. Then try -Algorithm SHA1 and compare with the form.', explain: 'The real SHA-256 starts a41c7e9f. Run Get-FileHash -Algorithm SHA1 and you get 02747F67..., the exact value the form recorded in its SHA-256 columns: someone copied the SHA-1. The fix is to record the real SHA-256 with a dated correction note, not to overwrite the old value.' },
          { q: 'What is the PID of the process that contains injected code?', accept: ['7524', 'pid 7524'], hint: 'Find a svchost.exe that breaks the normal rules, then confirm it in malfind.', explain: 'PID 7524 is an svchost.exe whose parent is rundll32.exe (not services.exe), with no -k argument, running in session 1, and malfind shows a private PAGE_EXECUTE_READWRITE region starting with an MZ header. This is a hollowed or injected process (T1055.012).' },
          { q: 'What is the PID of that process\'s parent?', accept: ['7392', 'pid 7392'], hint: 'PPID column in pslist or pstree.', explain: 'The PPID of 7524 is 7392, which is rundll32.exe. A real service host is always a child of services.exe (PID 720 here).' },
          { q: 'Which remote IP address does the injected process have an ESTABLISHED connection to?', accept: ['203.0.113.92', '203.0.113.92:443'], hint: 'windows.netscan, then Select-String with the injected process\'s PID from task 6.', explain: 'netscan shows PID 7524 ESTABLISHED to 203.0.113.92:443, created at 16:46:31 UTC, one minute after a CLOSED connection to the same address. A hollowed system process that keeps opening short TLS sessions to one external IP is command-and-control traffic; Thursday you will find the same address in the firewall log.' },
          { q: 'What is the full path of the DLL that the parent process runs? (from cmdline)', accept: ['C:\\ProgramData\\IntelGfx\\gfxsvc.dll', 'c:\\programdata\\intelgfx\\gfxsvc.dll,start', 'programdata\\intelgfx\\gfxsvc.dll', 'c:/programdata/intelgfx/gfxsvc.dll'], hint: 'windows.cmdline --pid with the parent PID from task 7.', explain: 'rundll32.exe (7392) runs C:\\ProgramData\\IntelGfx\\gfxsvc.dll with the export Start. A DLL in a made-up "IntelGfx" folder under ProgramData is the loader; it is the next item to examine on disk (tomorrow\'s lab).' },
          { q: 'pslist cannot show rundll32.exe\'s parent (PID 7316). What process name does psscan show for it?', accept: ['SpecViewer_Set', 'specviewer_setup.exe', 'specviewer_setup', 'specviewer_set.exe'], hint: 'psscan finds exited processes. Remember that names are cut to 14 characters.', explain: 'psscan shows PID 7316 as SpecViewer_Set, the first 14 characters of SpecViewer_Setup.exe, which ran at 14:03:41 UTC and exited 11 seconds later. It started rundll32.exe and left. A second copy (7480) ran at 14:04:15, probably the user trying again when nothing appeared.' },
          { q: 'Dump the injected region with windows.malfind --pid (the PID from task 6) --dump and hash the .dmp file. What are the first 8 hex characters of its SHA-256?', accept: ['b7f3c1e0', 'b7f3c1e09a4d5f62e8a13c7d904b6e2f5a8c1d3e7f09b2a4c6e8d1f3a5b7c9e0'], hint: 'The evidence folder is read-only: cd into work first (or use -o work). Then Get-FileHash the pid.*.vad.*.dmp file it wrote.', explain: 'The dumped region pid.7524.vad.0x1f0000-0x22ffff.dmp hashes to B7F3C1E0.... That hash is what you search for in the EDR and share with other teams, and the .dmp file is what you would scan with YARA or send for malware analysis. The dump is a derived item: record the command, the time and the hash in the case notes.' }
        ]
      },
      check: { questions: [
        { q: 'An analyst arrives at a running, compromised workstation. Following RFC 3227, which should be collected FIRST?', options: ['A full forensic image of the system disk through a write blocker', 'Firewall and proxy logs for the host, exported from the SIEM', 'Memory, including running processes and network connections', 'The most recent weekly backup tape of the workstation\'s disk'], answer: 2, explain: 'Memory and the process table are the most volatile items an analyst can practically capture. Disk is next; remote logs and archival media are least volatile.' },
        { q: 'A custody form shows a 40-character hexadecimal value in the field labeled SHA-256. What is the MOST likely explanation?', options: ['SHA-256 output length varies with file size', 'It is a SHA-1 hash or a truncated copy', 'It is an MD5 hash recorded in the wrong field', 'The evidence drive was encrypted when hashed'], answer: 1, explain: 'SHA-256 is always 64 hex characters, SHA-1 is 40, MD5 is 32. A 40-character value is a SHA-1 or a copy error, and must be corrected.' },
        { q: 'Why does a forensic examiner connect a suspect hard drive through a hardware write blocker?', options: ['To speed up imaging by bypassing the host\'s USB driver stack', 'To unlock BitLocker volumes so they can be imaged in the clear', 'To stop the host from writing to the evidence drive', 'To compress the image as it streams to the destination drive'], answer: 2, explain: 'Simply mounting a drive can change it. The write blocker allows reads and blocks writes, preserving integrity.' },
        { q: 'A help desk technician plans to reimage a compromised laptop today so the user can work. Legal has just issued a hold for the incident. What is the BEST response?', options: ['Stop the reimage, issue a loaner, and preserve the laptop or a verified image', 'Allow the reimage, since a hold covers email and documents, not endpoints', 'Reimage it now and record the old drive\'s serial number on the custody form', 'Have the user copy their documents to OneDrive first, then reimage it'], answer: 0, explain: 'Once a duty to preserve exists, destroying relevant evidence is spoliation. Preserve first, then rebuild. A loaner keeps the user productive.' },
        { q: 'Which statement about E01 images compared with raw (dd) images is correct?', options: ['E01 cannot hold case metadata, so examiners keep it on a separate custody sheet', 'Raw images embed per-block checksums, which is why courts prefer them over E01', 'Raw images use a proprietary format that only EnCase or FTK Imager can open', 'E01 supports compression and embeds case metadata and integrity checks'], answer: 3, explain: 'E01 stores examiner and case details, supports compression, and includes checksums and a stored hash. Raw is a plain byte stream readable by any tool.' },
        { q: 'In windows.pstree, an svchost.exe has PPID 6644, which is a powershell.exe. What should the analyst conclude?', options: ['Normal; svchost.exe is often launched by PowerShell during updates','Suspicious; legitimate svchost.exe is started by services.exe', 'Normal if the process runs from System32', 'Suspicious only if it has no network connections'], answer: 1, explain: 'Real service hosts are children of services.exe. Running from System32 does not make it legitimate; hollowing uses the real binary.' },
        { q: 'Which Volatility 3 plugin is MOST likely to reveal a process that has already exited or has been unlinked from the active process list?', options: ['windows.psscan', 'windows.pslist', 'windows.cmdline', 'windows.dlllist'], answer: 0, explain: 'psscan scans memory for process structures instead of walking the linked list, so it finds exited and unlinked processes that pslist misses.' },
        { q: 'malfind reports a PAGE_EXECUTE_READWRITE private region in msedge.exe that contains only zeros. What is the BEST interpretation?', options: ['Confirmed process hollowing, since RWX private memory in a browser is never legitimate', 'Evidence of a kernel rootkit hiding its code by zeroing the region in memory', 'Probably a benign JIT region; corroborate with other evidence before escalating', 'Proof that Edge is outdated and missing the patch that removes executable heaps'], answer: 2, explain: 'Browsers use JIT compilers that create executable, writable memory. A zero-filled region without an MZ header or shellcode is usually benign. Corroborate before calling it malicious.' },
        { q: 'A BitLocker-encrypted laptop is running and suspected of compromise. The recovery key has not been located. What should the analyst avoid?', options: ['Capturing memory', 'Powering the laptop off', 'Isolating the laptop with EDR', 'Recording the time of each action'], answer: 1, explain: 'Without the recovery key, powering off leaves an encrypted disk that cannot be examined. Capture memory and consider a live logical image while the volume is unlocked.' },
        { q: 'An analyst captures memory with WinPmem and later sees winpmem_mini_x in pslist. How should this be handled?', options: ['Treat it as an attacker tool and escalate, since it is not a standard Windows binary', 'Delete its entries from the image so the analysis shows only the original system', 'Discard the capture and re-acquire memory with a tool that leaves no footprint', 'Document it as the acquisition tool so others do not mistake it for malware'], answer: 3, explain: 'Every acquisition tool appears in the memory it captures. Record its name, PID and time on the custody form and in case notes.' }
      ] },
      submit: {
        prompt: 'Write two short sections for case KST-IR-2027-0406-01. (1) Custody corrections: list all six errors in the form, and for each, the corrective action and the note you would add to the case file. (2) Memory findings: describe the injected process, its parent chain back to the user, the evidence of injection, its network activity, and the two files on disk you want collected next, citing the plugin that supports each claim.',
        minWords: 250,
        rubric: ['Identifies all six custody errors with a correct corrective action for each', 'States the injected PID, parent chain and C2 address accurately with the supporting plugin', 'Explains why the msedge.exe malfind hit is a likely false positive', 'Names the next disk artifacts to collect and why']
      }
    },
    {
      n: 3,
      title: 'Disk artifacts, containment and recovery',
      summary: 'Run the Eric Zimmerman tools on a KAPE container and build the timeline in Kestrel Search.',
      learn: { html: `
<p>Memory tells you what is running now. Disk tells you what happened before: which programs ran, which files appeared, which folders the attacker browsed, and when. Windows records far more than most users realize, in places designed for performance and compatibility rather than security. Today you learn the artifacts that answer the questions an incident report must answer, the tools that collect and parse them, and then what to do with the answers: contain, eradicate, recover.</p>

<h4>Evidence of execution and presence</h4>
<p>Analysts sort artifacts by what they prove. Some prove a program <strong>ran</strong>, some only that a file <strong>existed</strong>, and some that a user <strong>opened</strong> a file or folder. Mixing these up is the most common error in junior reports.</p>
<table>
<tr><th>Artifact</th><th>Location</th><th>What it shows</th><th>Caveats</th></tr>
<tr><td>Prefetch</td><td><code>C:\\Windows\\Prefetch\\*.pf</code></td><td>Program executed: name, run count, last run time and up to seven earlier run times (Windows 8 and later), and files and folders the program touched in its first seconds.</td><td>Disabled by default on Windows Server. The .pf file is written about ten seconds after the program starts. For host programs such as rundll32.exe and svchost.exe, the command line changes the hash in the file name, so each DLL gets its own .pf.</td></tr>
<tr><td>Amcache</td><td><code>C:\\Windows\\AppCompat\\Programs\\Amcache.hve</code></td><td>Full path, SHA-1 of the file, size, and PE details such as product name, version and link (compile) date.</td><td>Proves the file was present and inventoried; strong but not absolute evidence of execution. The key's last write time is when Windows recorded the file, not necessarily when it ran.</td></tr>
<tr><td>Shimcache (AppCompatCache)</td><td>SYSTEM hive, <code>ControlSet001\\Control\\Session Manager\\AppCompatCache</code></td><td>Paths of executables Windows checked for compatibility, with the file's last modified time.</td><td>On Windows 10 and 11 it does not prove execution. It is written to the registry at shutdown, so a live system's hive may be missing recent entries.</td></tr>
<tr><td>SRUM</td><td><code>C:\\Windows\\System32\\sru\\SRUDB.dat</code></td><td>Per application and user: bytes sent and received, energy use, roughly hourly, for about a month or more.</td><td>Excellent for exfiltration volume per process. Records are written periodically, so the most recent hour may be missing.</td></tr>
<tr><td>UserAssist</td><td>NTUSER.DAT, <code>Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist</code></td><td>Programs the user launched through the GUI, with run count and last run time.</td><td>Value names are ROT13 encoded; parsers decode them. Command-line launches are not recorded.</td></tr>
<tr><td>LNK files</td><td><code>C:\\Users\\&lt;user&gt;\\AppData\\Roaming\\Microsoft\\Windows\\Recent</code></td><td>Shortcut created when a user opens a file: target path, target timestamps and size, volume serial and type, and sometimes the machine's NetBIOS name and MAC.</td><td>Survives deletion of the target. Shows files opened from USB drives and network shares.</td></tr>
<tr><td>Jump Lists</td><td><code>...\\Recent\\AutomaticDestinations</code> and <code>CustomDestinations</code></td><td>Recently opened files per application.</td><td>Applications are identified by an AppID; parsers map common ones.</td></tr>
<tr><td>ShellBags</td><td>NTUSER.DAT and UsrClass.dat</td><td>Folders a user browsed in Explorer, including network shares, USB drives and folders since deleted.</td><td>Proves folder access, not file access. Great for showing an intruder browsing a share.</td></tr>
</table>

<h4>File system artifacts</h4>
<p>NTFS keeps a <strong>Master File Table ($MFT)</strong>, one record per file and folder. Each record holds two sets of timestamps:</p>
<ul>
<li><strong>$STANDARD_INFORMATION ($SI):</strong> the times Explorer shows. Any program can change them through a normal Windows API call.</li>
<li><strong>$FILE_NAME ($FN):</strong> set by the kernel when the file is created, moved or renamed. Much harder to change.</li>
</ul>
<p>Each set has four times, often written MACB: Modified, Accessed, MFT record Changed, Born (created). <strong>Timestomping</strong> (ATT&amp;CK T1070.006) is when malware sets a file's $SI times to an old date so it blends in. The classic tell: $SI created is earlier than $FN created, and the $SI time has zero fractional seconds. MFTECmd flags both: <code>SI&lt;FN</code> and <code>uSecZeros</code>. Sysmon event ID 2 ("a process changed a file creation time") records the change directly, if Sysmon is installed.</p>
<p>Two more MFT signals help. MFTECmd's <code>Copied</code> flag marks files whose created time is later than their modified time, which is what a copy looks like: the copy is "born" now but keeps the original's modified date. A burst of copied files in an odd folder is a sign of data staging. And an alternate data stream named <code>Zone.Identifier</code> (the Mark of the Web) records that a file came from the internet, often with the <code>HostUrl</code> it was downloaded from. <code>ZoneId=3</code> means the Internet zone.</p>
<p>The <strong>USN journal ($UsnJrnl:$J)</strong> is NTFS's change log: every create, rename, data change and delete, with a reason code and time. It shows files that no longer exist, such as a tool the attacker deleted. It is size-limited and rolls over, often within days on a busy system, so collect it early. <strong>$LogFile</strong> is a shorter transaction log used for file system recovery.</p>

<h4>Event logs and registry hives</h4>
<p>Event logs live in <code>C:\\Windows\\System32\\winevt\\Logs\\*.evtx</code>. You have used them all course: 4624 logons (with logon type: 2 interactive, 3 network, 7 unlock, 10 remote interactive), 4672 special privileges, 4688 process creation, 4698 scheduled task created, 7045 service installed, 1102 audit log cleared, 4778 and 4779 for RDP session reconnect and disconnect, and Sysmon IDs 1 (process), 2 (file time changed), 3 (network), 11 (file created).</p>
<p>The registry is a set of files called hives. The system hives SAM, SECURITY, SOFTWARE and SYSTEM are in <code>C:\\Windows\\System32\\config</code>. Each user has NTUSER.DAT in the profile folder and UsrClass.dat in <code>AppData\\Local\\Microsoft\\Windows</code>. Hives have transaction logs (.LOG1, .LOG2); a "dirty" hive collected from a live system needs those logs replayed, which the parsing tools do for you. Persistence locations to check include the Run and RunOnce keys, services under SYSTEM, and Winlogon values.</p>

<h4>KAPE: collect and parse fast</h4>
<p><strong>KAPE</strong> (Kroll Artifact Parser and Extractor) is a free triage tool by Eric Zimmerman. It does two jobs:</p>
<ul>
<li><strong>Targets</strong> (.tkape files) define what to collect: the $MFT, event logs, registry hives, Prefetch, Amcache, browser history, and so on. Compound targets group many: <code>KapeTriage</code> and <code>!SANS_Triage</code> are common. KAPE reads locked files such as the $MFT and live registry hives through raw disk access.</li>
<li><strong>Modules</strong> (.mkape files) define what to run on the collected files. The compound module <code>!EZParser</code> runs the Eric Zimmerman parsers and writes CSV output.</li>
</ul>
<pre class="data">kape.exe --tsource C: --tdest D:\\kape\\tout --target KapeTriage --vhdx KST-ENG-WS-012
kape.exe --msource F:\\ --mdest D:\\kape\\mout --module !EZParser</pre>
<p>The first command collects from drive C: into a VHDX container (a virtual disk you can mount read-only later). The second, run on the analysis workstation with the container mounted as F:, parses the collection. A triage package of a few gigabytes is collected in minutes, compared with hours for a full disk image. <code>gkape.exe</code> is the graphical front end that builds the same command line.</p>

<h4>Eric Zimmerman tools</h4>
<table>
<tr><th>Tool</th><th>Parses</th><th>Example</th></tr>
<tr><td>PECmd</td><td>Prefetch</td><td><code>PECmd.exe -d C:\\Windows\\Prefetch --csv out</code></td></tr>
<tr><td>MFTECmd</td><td>$MFT, $J, $LogFile, $Boot</td><td><code>MFTECmd.exe -f C:\\$MFT --csv out</code></td></tr>
<tr><td>RECmd</td><td>Registry hives, using batch files of keys to extract</td><td><code>RECmd.exe -d hives --bn BatchExamples\\Kroll_Batch.reb --csv out</code></td></tr>
<tr><td>EvtxECmd</td><td>Event logs, normalized by maps into common columns</td><td><code>EvtxECmd.exe -d C:\\Windows\\System32\\winevt\\Logs --csv out</code></td></tr>
<tr><td>AmcacheParser, AppCompatCacheParser</td><td>Amcache.hve, Shimcache</td><td><code>AmcacheParser.exe -f Amcache.hve --csv out</code></td></tr>
<tr><td>LECmd, JLECmd, SBECmd, SrumECmd</td><td>LNK files, Jump Lists, ShellBags, SRUM</td><td>Same <code>-d</code> or <code>-f</code> and <code>--csv</code> pattern</td></tr>
<tr><td>Timeline Explorer</td><td>Any of the CSVs above</td><td>Filter, sort, group by column, search, and tag rows of interest.</td></tr>
</table>
<p>EvtxECmd maps put the important fields of each event ID into columns named <code>PayloadData1</code> to <code>PayloadData6</code> and <code>ExecutableInfo</code>, so a Sysmon process event and a 4624 logon can sit in one sortable table.</p>
<p>In this course you run the same tools in Kestrel Terminal against a mounted KAPE container, and you search their CSV output in Kestrel Search, which does the job Timeline Explorer does at work: filter, sort, group and line up rows from different artifacts into one timeline.</p>

<h4>Building a timeline</h4>
<p>A timeline turns hundreds of thousands of rows into the story of the incident. The method:</p>
<ol>
<li><strong>Normalize time.</strong> Eric Zimmerman tools output UTC. Keep the technical timeline in UTC and convert only in the executive summary.</li>
<li><strong>Start from a known-bad pivot:</strong> a file path, hash, account or time from the alert or from memory analysis.</li>
<li><strong>Work outward in time.</strong> What happened in the minutes before (how it arrived) and after (what it did)? Filter each CSV on the pivot, then on the time window.</li>
<li><strong>Corroborate.</strong> One artifact is a lead; two independent artifacts are a finding. Prefetch plus Sysmon plus the $MFT for the same execution is strong.</li>
<li><strong>Record the source for every row:</strong> time, host, artifact, event, and why it matters.</li>
<li><strong>Mind the traps:</strong> the Prefetch ten-second lag, Amcache and Shimcache times that are not execution times, forged $SI times, and the difference between a program's last run and its first run (look at all the run times, not only LastRun).</li>
</ol>
<p>A <strong>super timeline</strong> merges every artifact into one sorted list, usually with plaso (log2timeline). It is thorough but huge. In a SOC, a targeted timeline built from the pivots above is faster and usually enough.</p>
<div class="callout"><strong>Exam tip:</strong> A question that asks how to detect timestomping wants "compare $STANDARD_INFORMATION with $FILE_NAME timestamps." A question that asks which artifact shows a program ran and how many times wants Prefetch.</div>

<h4>Worked example: one execution, three artifacts</h4>
<p>A Plant 1 laptop, KST-LT-0311, raised an EDR alert for a remote access tool. The alert names <code>C:\\Users\\Public\\remote_help.exe</code>. Here is how the three artifacts line up (all UTC):</p>
<pre class="data">PECmd    REMOTE_HELP.EXE-5B21C0D4.pf  SourceCreated 2027-03-29 19:42:18  RunCount 4
         LastRun 2027-04-01 02:10:05  PreviousRun0 2027-03-31 02:10:04
         PreviousRun1 2027-03-30 02:10:06  PreviousRun2 2027-03-29 19:42:08
Amcache  c:\\users\\public\\remote_help.exe  FileKeyLastWriteTimestamp 2027-03-29 19:42:10
         ProductName: (blank)  SHA1 4be1c09e...  LinkDate 2027-03-02 11:20:41
MFTECmd  .\\Users\\Public  remote_help.exe  Created0x10 2027-03-29 19:41:57  Created0x30 2027-03-29 19:41:57
         ZoneIdContents: (none)  Copied: False</pre>
<p>Reading it: the file was created at 19:41:57 and first ran eleven seconds later (PreviousRun2, the oldest of four runs, at 19:42:08). Amcache recorded it two seconds after that, and the .pf file itself was written at 19:42:18, ten seconds after the first run, exactly as expected. If you had reported LastRun as "when it ran," you would be three days late. The three later runs are each at about 02:10, a day apart: that pattern points to a scheduled task, so the next step is Security event 4698 and the Tasks folder. There is no Zone.Identifier stream, so the file did not arrive through a browser download; check how it got there (SMB copy from another host, or written by another process). Each artifact alone is a lead. Together they give first execution, persistence and a delivery question to answer.</p>

<h4>Containment strategies</h4>
<p>Containment limits damage while you finish scoping. Choose the method by what you are containing and what it will cost the business.</p>
<table>
<tr><th>Strategy</th><th>How</th><th>Trade-offs</th></tr>
<tr><td>Host isolation</td><td>EDR network containment: the host can talk only to the EDR console.</td><td>Fast and keeps memory and remote access. The user loses network access; servers may stop serving the business.</td></tr>
<tr><td>Segmentation</td><td>Move hosts into a quarantine VLAN, or add firewall rules between zones (for example, block SMB from workstations to servers).</td><td>Contains many hosts at once, including ones without EDR. Needs network team time; broad rules can break applications.</td></tr>
<tr><td>Account actions</td><td>Disable the account, reset the password, revoke sessions and tokens, remove group memberships.</td><td>Stops credential reuse. Resetting a service account can break the applications that use it. Stolen Kerberos tickets may stay valid until they expire unless you act on them.</td></tr>
<tr><td>Blocking</td><td>Firewall, proxy and DNS blocks for C2 addresses and domains; email blocks for senders and URLs.</td><td>Cheap and broad. Attackers rotate infrastructure, so blocks alone do not contain.</td></tr>
<tr><td>Shutdown or disconnection</td><td>Power off systems or cut an internet link.</td><td>Last resort for active destruction. Loses volatile evidence and stops business.</td></tr>
</table>
<p><strong>Tipping off the attacker.</strong> If you contain one host at a time while the attacker still has others, they notice. They may switch to new infrastructure, destroy logs, or launch ransomware early. When the attacker is quiet and the scope is understood, plan a coordinated containment window: isolate all known hosts, disable all known accounts and block all known infrastructure at the same moment. When the attacker is actively destroying data, contain immediately and accept the risk. Some organizations will watch an attacker for a while to learn more, but only with executive and legal approval and only when the risk to the business is low.</p>
<p>When choosing a strategy, weigh the same factors every time: the damage the attacker could still do, the need to preserve evidence, the availability of the service to the business, the time and people the strategy needs, how effective it will be (partial or complete), and how long it must stay in place. Write the choice and the reasons in the incident log. If the decision is questioned later, the log shows it was deliberate.</p>
<p><strong>Short-term containment</strong> (isolate, block) buys time. <strong>Long-term containment</strong> keeps the business running safely while you rebuild: for example, temporary firewall rules and extra monitoring on a server you cannot take offline.</p>

<h4>Eradication</h4>
<ul>
<li>Remove every persistence mechanism you found: scheduled tasks, services, Run keys, WMI subscriptions, rogue accounts.</li>
<li>Rebuild rather than clean workstations when possible. You can never be sure you found every change on a compromised host.</li>
<li>Reset every compromised credential and every privileged credential the attacker could have seen. If a domain controller was compromised or a forged Kerberos ticket is suspected, reset the krbtgt account password twice, with replication time between resets.</li>
<li>Close the way in: block the delivery domain, fix the vulnerable setting, patch the exploited system.</li>
<li>Hunt the whole fleet for every indicator (hashes, paths, task names, C2 addresses) before declaring eradication complete.</li>
</ul>

<h4>Recovery and validation</h4>
<ul>
<li>Restore data from backups taken before the earliest attacker activity, and rebuild systems from known-good images. Patch and harden before reconnecting.</li>
<li>Return systems in phases, starting with the most important to the business, while watching closely.</li>
<li>Monitor at a heightened level for a defined period (Kestrel uses 14 days) with detections written for this attacker's indicators.</li>
<li>Validate: rescan, re-run the IOC hunt, confirm persistence is gone, confirm logging and EDR are working on restored systems, and get the business owner's sign-off that the system works.</li>
</ul>
<p>Recovery is done when the business is running normally and you have evidence, not hope, that the attacker is gone.</p>
` },
      lab: {
        title: 'Parse the KAPE container with the EZ tools and build the timeline',
        intro: `<p>Wednesday 2027-04-07, 14:30 CDT. Case KST-IR-2027-0406-01 continues. Item 02, the KAPE triage container from KST-ENG-WS-012, is mounted read-only as <code>F:\\</code> on the forensic workstation. KAPE keeps the source drive letter as a folder, so the host's <code>C:\\</code> is <code>F:\\C</code>. Your pivots from yesterday's memory analysis: <code>SpecViewer_Setup.exe</code>, <code>C:\\ProgramData\\IntelGfx\\gfxsvc.dll</code>, svchost PID 7524 and 203.0.113.92.</p>
<p>First run the Eric Zimmerman tools in Kestrel Terminal (PECmd, MFTECmd, AmcacheParser, EvtxECmd) against the raw artifacts and read their CSV output with <code>Import-Csv</code>. Then open the same parsed output in Kestrel Search, where it is indexed as <code>index=forensics</code> with one sourcetype per tool (<code>pecmd</code>, <code>mftecmd</code>, <code>amcacheparser</code>, <code>evtxecmd</code>), and build the attacker's timeline from the download to the last action before containment. All EZ tool times are UTC.</p>`,
        tools: [{ id: 'terminal', scenario: 'w13-ez', label: 'Open KST-IT-WS-014 with the KAPE container in Kestrel Terminal' }],
        search: { datasets: ['w13-kst-eng-ws-012-pecmd-output', 'w13-kst-eng-ws-012-mftecmd-mft-output', 'w13-kst-eng-ws-012-amcache-unassociatedfileentries', 'w13-kst-eng-ws-012-evtxecmd-output'], query: 'index=forensics | stats count, min(_time) AS first, max(_time) AS last BY sourcetype | eval first=strftime(first, "%Y-%m-%d %H:%M:%S"), last=strftime(last, "%Y-%m-%d %H:%M:%S")' },
        files: [
          { name: 'KST-ENG-WS-012_PECmd_Output.csv', path: 'data/labs/w13/KST-ENG-WS-012_PECmd_Output.csv', note: 'PECmd output: one row per .pf file. LastRun plus PreviousRun0-6 are the last eight run times. Searchable as index=forensics sourcetype=pecmd (_time = LastRun).' },
          { name: 'KST-ENG-WS-012_Amcache_UnassociatedFileEntries.csv', path: 'data/labs/w13/KST-ENG-WS-012_Amcache_UnassociatedFileEntries.csv', note: 'AmcacheParser output: path, SHA-1, product name and version. sourcetype=amcacheparser.' },
          { name: 'KST-ENG-WS-012_MFTECmd_MFT_Output.csv', path: 'data/labs/w13/KST-ENG-WS-012_MFTECmd_MFT_Output.csv', note: 'MFTECmd output for the trimmed $MFT (about 580 records). 0x10 columns are $STANDARD_INFORMATION, 0x30 are $FILE_NAME. sourcetype=mftecmd (_time = Created0x10).' },
          { name: 'KST-ENG-WS-012_EvtxECmd_Output.csv', path: 'data/labs/w13/KST-ENG-WS-012_EvtxECmd_Output.csv', note: 'EvtxECmd output: Security, System and Sysmon events (about 210 rows) normalized by maps. sourcetype=evtxecmd.' }
        ],
        steps: [
          { text: 'Open the terminal, cd to C:\\Cases\\KST-IR-2027-0406-01, read README.txt, and list the raw artifacts under F:\\C (Prefetch, $MFT, Amcache.hve, the event logs).', min: 4 },
          { text: 'Run PECmd.exe -f on the SpecViewer_Setup prefetch file, then PECmd.exe -d on the whole Prefetch folder with --csv .\\work\\ez. Read RunCount, LastRun and every other run time. Answer tasks 1 and 2.', min: 7 },
          { text: 'Run MFTECmd.exe on \'F:\\C\\$MFT\' into work\\ez. Read the Zone.Identifier rows with Import-Csv, then use --de on the gfxsvc.dll entry to compare $STANDARD_INFORMATION and $FILE_NAME. Answer tasks 3 and 4.', min: 9 },
          { text: 'Run AmcacheParser.exe and EvtxECmd.exe into work\\ez and look up every executable under C:\\ProgramData\\IntelGfx in the Amcache CSV. Answer task 9.', min: 6 },
          { text: 'Open Kestrel Search with the four parsed datasets. In sourcetype=evtxecmd, find the Sysmon event that recorded the timestomp, the scheduled task (4698) and the adm_jsmith logons. Answer tasks 5, 6 and 10.', min: 10 },
          { text: 'In sourcetype=mftecmd, find the burst of files with Copied=True in a folder users never use (stats count BY ParentPath) and count them. Answer tasks 7 and 8.', min: 7 },
          { text: 'Build a 15-event timeline with one search over index=forensics sorted by _time, from the ZIP download to the sc.exe commands. Note why the timestomped DLL falls outside your time window unless you search for it by name. Keep the table for Submit.', min: 12 }
        ],
        tasks: [
          { q: 'When did SpecViewer_Setup.exe FIRST execute? (UTC, YYYY-MM-DD HH:MM:SS)', accept: ['2027-04-05 14:03:41', '2027-04-05 14:03:41 utc', '2027-04-05t14:03:41', '2027-04-05t14:03:41z', '2027-04-05 14:03:41.4546923', '14:03:41', '04/05/2027 14:03:41', '4/5/2027 14:03:41'], hint: 'LastRun is the most recent run. With RunCount 2, the first run is in "Other run times" (PreviousRun0). Sysmon event 1 confirms it.', explain: 'Prefetch shows RunCount 2, LastRun 14:04:15 and PreviousRun0 14:03:41. The first execution was 2027-04-05 14:03:41 UTC (09:03:41 CDT), confirmed by Sysmon event 1 for PID 7316 at 14:03:41. Reporting LastRun as the first execution is a common mistake. The .pf file was created at 14:03:51, about ten seconds after the first run, as expected.' },
          { q: 'How many times did SpecViewer_Setup.exe run?', accept: ['2', 'two', 'twice', '2 times'], hint: 'Run count in PECmd output.', explain: 'RunCount is 2. Sysmon shows two process creations (PIDs 7316 and 7480). The user most likely ran it again when the "installer" seemed to do nothing.' },
          { q: 'From which domain was the dropper\'s ZIP file downloaded?', accept: ['specviewer-download.example', 'https://specviewer-download.example', 'https://specviewer-download.example/', 'https://specviewer-download.example/dl/specviewer_setup.zip', 'specviewer-download.example/dl/specviewer_setup.zip'], hint: 'MFT rows with IsAds = True and a FileName ending in :Zone.Identifier.', explain: 'The Zone.Identifier stream on SpecViewer_Setup.zip has ZoneId=3 (Internet) and HostUrl=https://specviewer-download.example/dl/SpecViewer_Setup.zip. The extracted EXE\'s own Zone.Identifier points back to the ZIP through ReferrerUrl, which links the two. Block the domain and search proxy logs for other visitors.' },
          { q: 'gfxsvc.dll was timestomped. What is its real creation time from $FILE_NAME? (UTC, to the second)', accept: ['2027-04-05 14:03:44', '2027-04-05 14:03:44.5138684', '2027-04-05 14:03:44 utc', '2027-04-05t14:03:44', '2027-04-05t14:03:44z', '14:03:44', '04/05/2027 14:03:44', '4/5/2027 14:03:44'], hint: 'MFTECmd --de on the gfxsvc.dll entry, or Created0x30 in the CSV.', explain: 'Created0x10 ($SI) says 2021-06-14 09:12:05.0000000 with zero fractions, flagged by both SI<FN and uSecZeros. Created0x30 ($FN) says 2027-04-05 14:03:44, three seconds after the dropper first ran. Sysmon event 2 at 14:03:46 shows SpecViewer_Setup.exe changing the file\'s creation time to 2021. This is T1070.006 Timestomp.' },
          { q: 'Which Sysmon event ID recorded the timestomp directly?', accept: ['2', 'event 2', 'event id 2', 'sysmon 2', 'eid 2', 'id 2'], hint: 'In sourcetype=evtxecmd, look for a MapDescription that mentions a creation time.', explain: 'Sysmon event ID 2, "File creation time changed," logs the process, the file, the new creation time and the previous one. It is one of the few direct detections for timestomping.' },
          { q: 'What is the name of the scheduled task the malware created for persistence?', accept: ['IntelGfxUpdate', '\\intelgfxupdate'], hint: 'Security event 4698 in sourcetype=evtxecmd, or the Tasks folder under F:\\C\\Windows\\System32.', explain: 'Event 4698 at 14:05:10 shows task \\IntelGfxUpdate, action rundll32.exe C:\\ProgramData\\IntelGfx\\gfxsvc.dll,Start, triggered at logon. The task file C:\\Windows\\System32\\Tasks\\IntelGfxUpdate was created at the same second. This is T1053.005 and must be removed during eradication.' },
          { q: 'Which folder did the attacker use to stage collected files? (full path)', accept: ['C:\\PerfLogs\\Q1', 'c:\\perflogs\\q1\\', '.\\perflogs\\q1', 'perflogs\\q1', 'c:/perflogs/q1', '\\perflogs\\q1'], hint: 'Many files with Copied = True created within a few minutes, in a folder users never use.', explain: 'Between 15:40:02 and 15:52:40 on 04-06, engineering files appeared in C:\\PerfLogs\\Q1 with Copied = True (born that day, modified months earlier). Sysmon shows robocopy pulling them from \\\\KST-FS-01\\Engineering\\Projects\\KPA-4400. PerfLogs is an empty default Windows folder that attackers like for staging (T1074.001 Local Data Staging).' },
          { q: 'How many files were staged in that folder? (do not count the folder itself)', accept: ['38', 'thirty-eight', 'thirty eight'], hint: 'Filter ParentPath to the staging folder with IsDirectory=False and IsAds=False.', explain: 'There are 38 files in .\\PerfLogs\\Q1, about 1.9 GB of drawings, STEP models, PDFs and spreadsheets for the KPA-4400 pump line. 7za.exe then compressed them into C:\\PerfLogs\\eng_q1.7z at 15:57.' },
          { q: 'gfxsync.exe is a renamed tool. What is the real tool, according to Amcache?', accept: ['rclone', 'rclone.exe', 'rclone 1.66.0', 'rclone 1.66', 'rclone v1.66.0'], hint: 'ProductName and Version for c:\\programdata\\intelgfx\\gfxsync.exe in the AmcacheParser CSV.', explain: 'Amcache shows ProductName rclone, version 1.66.0. Renaming does not change a file\'s embedded version information. rclone is a legitimate cloud sync tool widely abused for exfiltration; its command line (copy ... drop:inbound --config gs.conf) and the connections to 203.0.113.93:443 show the archive being uploaded (T1567.002).' },
          { q: 'adm_jsmith logged on to this workstation on 2027-04-02. What logon type was it? (number)', accept: ['10', 'type 10', 'logontype 10', 'logon type 10', 'remoteinteractive', 'remote interactive'], hint: 'EventId 4624 rows for KESTREL\\adm_jsmith. A 4779 follows. Widen the time range if you set one.', explain: 'Logon type 10 is RemoteInteractive (RDP), from KST-IT-WS-002. Event 4779 shows the session was disconnected at 15:42 but never logged off, so the domain admin\'s credentials stayed in LSASS. On 04-06 the attacker ran quser (15:22), found the session, and dumped LSASS with comsvcs.dll MiniDump (15:25). This is the root of the privilege escalation. It is the third time attackers have used adm_jsmith (Weeks 7 and 9, both in February). His password was reset in the 26 February containment and he has been targeted again, through the same habit that exposed him in Week 9: a disconnected RDP session leaves the new password in LSASS just like the old one. Resets do not fix habits. The lasting fix is to sign out instead of disconnecting (a GPO can end disconnected sessions) and to use Restricted Admin mode or Remote Credential Guard for admin RDP.' }
        ]
      },
      check: { questions: [
        { q: 'An analyst needs to prove that a specific executable ran on a Windows 11 workstation and how many times. Which artifact BEST answers this?', options: ['Shimcache', 'ShellBags', 'LNK files', 'Prefetch'], answer: 3, explain: 'Prefetch records execution, run count and up to eight run times. Shimcache on Windows 10/11 shows presence, not execution. ShellBags and LNK files show folder and file access.' },
        { q: 'A file\'s $STANDARD_INFORMATION created time is 2019-03-01 00:00:00.0000000, but its $FILE_NAME created time is yesterday. What does this MOST likely indicate?', options: ['Timestomping', 'The file was restored from backup', 'NTFS corruption', 'Daylight saving time adjustment'], answer: 0, explain: '$SI earlier than $FN, with zero fractional seconds, is the classic timestomping pattern (T1070.006). $FN is set by the kernel and rarely forged.' },
        { q: 'Which KAPE component defines what files to collect from a system?', options: ['Modules', 'Maps', 'Targets', 'Batch files'], answer: 2, explain: 'Targets (.tkape) define collection; modules (.mkape) define processing. Maps belong to EvtxECmd; batch files to RECmd.' },
        { q: 'An analyst wants to know how many bytes a suspicious process sent over the network each hour during the last two weeks, but no network logs exist for that host. Which artifact should they parse?', options: ['Amcache', 'SRUM', 'UserAssist', 'Jump Lists'], answer: 1, explain: 'SRUM records per-application network bytes sent and received at roughly hourly intervals for about a month.' },
        { q: 'Prefetch for a tool shows RunCount 3, LastRun 2027-04-06 10:15:00 and PreviousRun0 2027-04-06 09:40:00, PreviousRun1 2027-04-05 22:01:00. When did the tool FIRST run?', options: ['2027-04-06 10:15:00', '2027-04-06 09:40:00', '2027-04-05 22:01:00', 'Cannot be determined'], answer: 2, explain: 'With three runs, LastRun is the third, PreviousRun0 the second and PreviousRun1 the first. The first run was 2027-04-05 22:01:00.' },
        { q: 'An attacker is quietly active on three known hosts. The SOC isolates one host now and plans to handle the others next week. What is the MAIN risk?', options: ['The attacker notices and shifts infrastructure or speeds up destruction on the other hosts', 'EDR licenses for the isolated host are consumed for a week without any benefit', 'The isolated host loses its DHCP lease and cannot rejoin the network after cleanup', 'Little risk, since an attacker on a quiet host rarely watches for isolation events'], answer: 0, explain: 'Piecemeal containment tips off the attacker. When the attacker is quiet and scope is known, coordinate containment of all hosts, accounts and infrastructure at once.' },
        { q: 'Ransomware is actively encrypting a file server right now. What is the BEST containment action?', options: ['Wait for a coordinated containment window next weekend', 'Email all users to stop saving files', 'Run a full antivirus scan of the server', 'Isolate the server and the source host immediately'], answer: 3, explain: 'Active destruction justifies immediate containment even at the cost of tipping off the attacker. Isolation stops spread while preserving memory.' },
        { q: 'During eradication, a compromised workstation has had its malware files and scheduled task removed. What is the BEST next step for the workstation itself?', options: ['Return it to the user, since the malware files and scheduled task are gone', 'Reimage it from a known-good image, since other changes may have been missed', 'Run one more antivirus scan and return it to service if the scan is clean', 'Defragment the disk to overwrite any remnants of the deleted malware files'], answer: 1, explain: 'You can never be certain a compromised host is fully clean. Rebuilding from a known-good image is the reliable choice for workstations.' },
        { q: 'Which artifact can show that a user browsed a folder on a network share, even if that folder has since been deleted?', options: ['ShellBags', 'Prefetch', 'Amcache', 'SRUM'], answer: 0, explain: 'ShellBags in NTUSER.DAT and UsrClass.dat record folders viewed in Explorer, including network and removable locations and deleted folders.' },
        { q: 'A restored server has been back online for two days. Which activity BEST validates recovery?', options: ['Closing the ticket, since users have worked on the server for two days without issues', 'Changing the server\'s host name and IP address so the attacker cannot find it again', 'Re-running the IOC hunt, confirming telemetry works and getting owner sign-off', 'Deleting the incident timeline and temporary case files to reduce data exposure'], answer: 2, explain: 'Validation means evidence that the attacker is gone and the system works: IOC hunts, working telemetry, confirmed removal of persistence, and owner sign-off.' }
      ] },
      submit: {
        prompt: 'Paste your 15-event timeline for KST-ENG-WS-012 as a table (UTC time, artifact, event, significance), from the ZIP download to the sc.exe commands against KST-FS-01, built from your Kestrel Search results and EZ tool output. Every row must cite the artifact it came from, and at least five rows must be corroborated by a second artifact. Then write a short containment and eradication plan for this host and the accounts involved: what to contain, in what order, what to remove, which credentials to reset, and what you would hunt for across the fleet.',
        minWords: 250,
        rubric: ['Timeline has 15 accurate events in order with correct UTC times and cited artifacts', 'At least five events are corroborated by a second artifact', 'Containment plan addresses hosts, accounts and infrastructure and considers tipping off the attacker', 'Eradication plan removes the scheduled task and tools, rebuilds the host, resets the right credentials and hunts fleet-wide']
      }
    },
    {
      n: 4,
      title: 'Scenario "Before the lock"',
      summary: 'Scope, contain and document the ransomware precursor across EDR, Terminal, Search and the Case Manager, then write the report.',
      learn: { html: `
<p>An incident is not finished when the attacker is gone. It is finished when the organization understands why it happened, has fixed what let it happen, and has a written record that leadership, auditors, insurers and maybe a court can rely on. Today covers post-incident activity: root cause analysis, lessons learned, metrics, and the two reports every serious incident needs. Then you write them for case KST-IR-2027-0406-01.</p>

<h4>Root cause analysis</h4>
<p><strong>Root cause analysis (RCA)</strong> finds the underlying conditions that allowed an incident, so that fixing them prevents the same class of incident, not just this one. Separate three things:</p>
<ul>
<li><strong>Proximate cause:</strong> the immediate trigger. "A user ran a fake installer."</li>
<li><strong>Root cause:</strong> the condition that, if it had not existed, would have prevented the incident or limited it to something minor. "Domain admin credentials were exposed on ordinary workstations because administrators used them for routine RDP sessions."</li>
<li><strong>Contributing factors:</strong> conditions that made it worse or slower to detect. "Engineering users have local admin rights." "Downloads from newly registered domains are not blocked."</li>
</ul>
<p>The <strong>five whys</strong> technique asks "why?" until the answer is a condition you can fix:</p>
<ol>
<li>Why was the file server almost encrypted? The attacker had domain admin credentials.</li>
<li>Why did they have them? They dumped LSASS on a workstation where a domain admin session was still open.</li>
<li>Why was a domain admin session on that workstation? An administrator used his domain admin account to RDP in for a software install and disconnected instead of logging off.</li>
<li>Why did he use a domain admin account for a workstation task? Kestrel has no separate workstation-admin accounts or admin tiering.</li>
<li>Why not? The privileged access model was never designed; admin accounts were created ad hoc.</li>
</ol>
<p>The last answer is a root cause the CISO can fund a fix for. A <strong>fishbone (Ishikawa) diagram</strong> does the same job visually, grouping causes into categories such as people, process, technology and environment.</p>
<p>Keep RCA <strong>blameless</strong>. "The admin made a mistake" fixes nothing and teaches people to hide mistakes. "The process allowed domain admin accounts on workstations, and nothing warned against it" leads to a control.</p>

<h4>The lessons-learned meeting</h4>
<p>Hold it soon (Kestrel's plan says within 10 business days of closure) while memories are fresh, with everyone who had a role: SOC, IT operations, the IC, communications, legal, and the business owners affected. Useful questions:</p>
<ul>
<li>Exactly what happened, and when? Does everyone agree on the timeline?</li>
<li>What went well? Keep doing it.</li>
<li>Where did we lose time: detection, escalation, decisions, access, tooling?</li>
<li>Were the plan and playbooks followed? Were they adequate?</li>
<li>What information did we need sooner, and where would it have come from?</li>
<li>What earlier signs did we miss, and what detection would catch them next time?</li>
<li>What should change: controls, detections, plan, training, contracts?</li>
</ul>
<p>Every improvement leaves the meeting with an <strong>owner and a due date</strong> and goes on a tracked list. In CSF 2.0 terms these are Improvement outcomes in the Identify Function, and NIST SP 800-61 Rev. 3 expects them to feed every other Function: new Protect controls, new Detect rules, plan changes under Govern.</p>

<h4>IR metrics</h4>
<table>
<tr><th>Metric</th><th>Measures</th><th>Start and stop</th></tr>
<tr><td>Dwell time</td><td>How long the attacker was present undetected</td><td>Initial compromise to detection</td></tr>
<tr><td>Mean time to detect (MTTD)</td><td>Detection speed across incidents</td><td>Start of malicious activity to first alert, averaged</td></tr>
<tr><td>Mean time to acknowledge (MTTA)</td><td>Queue responsiveness</td><td>Alert raised to an analyst picking it up</td></tr>
<tr><td>Mean time to contain (MTTC)</td><td>How fast damage was stopped</td><td>Detection to containment of the last known affected asset</td></tr>
<tr><td>Mean time to respond or recover (MTTR)</td><td>Overall response speed</td><td>Detection to recovery (definitions vary; state yours)</td></tr>
<tr><td>Time to notify</td><td>Compliance with legal and contract clocks</td><td>Trigger (discovery or declaration) to notification sent</td></tr>
<tr><td>Scope and impact</td><td>Size of the incident</td><td>Hosts, accounts and records affected; downtime; cost</td></tr>
</table>
<p>Two rules make metrics honest. Define the start and stop events in writing, because "MTTR" means different things in different SOCs. And measure to the <em>last</em> affected asset: containing the first host in three minutes means little if the second host stays online for three hours.</p>
<p>Worked example from an earlier Kestrel incident: a phishing payload first ran at 2027-02-10 15:12 UTC, the EDR alerted at 2027-02-10 21:40 UTC, the first host was isolated at 21:49 and the second, found by scoping, at 23:05. Dwell time is 6 h 28 min. Time to contain is measured to 23:05: 1 h 25 min, not 9 minutes.</p>

<h4>Two reports, two audiences</h4>
<p>A <strong>technical incident report</strong> is written for the SOC, IT, auditors, the insurer's forensic firm and possibly counsel. It must let a skilled reader verify every conclusion. An <strong>executive summary</strong> is written for the CISO, CIO, executive team and board. It must let a busy non-technical reader understand the risk and make decisions in five minutes.</p>
<table>
<tr><th>Technical report section</th><th>Contents</th></tr>
<tr><td>Header</td><td>Case ID, classification (for example, Confidential, prepared at the direction of counsel, if legal says so), author, date, version.</td></tr>
<tr><td>Summary</td><td>One paragraph: what happened, impact, status.</td></tr>
<tr><td>Scope and sources</td><td>Systems, accounts and time window examined; evidence items with custody references; what was not examined.</td></tr>
<tr><td>Timeline</td><td>UTC, one event per row, with the source artifact for each.</td></tr>
<tr><td>Findings</td><td>By attack stage (initial access, execution, persistence, privilege escalation, lateral movement, collection, exfiltration, impact), each with ATT&amp;CK ID and evidence.</td></tr>
<tr><td>Indicators of compromise</td><td>Hashes, file paths, task and service names, IPs, domains, accounts.</td></tr>
<tr><td>Response actions</td><td>Containment, eradication and recovery steps with times and owners.</td></tr>
<tr><td>Root cause and contributing factors</td><td>From the RCA.</td></tr>
<tr><td>Recommendations</td><td>Specific, prioritized, each with an owner.</td></tr>
<tr><td>Appendices</td><td>Queries used, tool versions, full IOC list, custody forms.</td></tr>
</table>
<table>
<tr><th>Executive summary element</th><th>Example</th></tr>
<tr><td>What happened, in one or two plain sentences</td><td>"A criminal group gained access to an engineering computer through a fake software download and tried to lock our file server with ransomware."</td></tr>
<tr><td>Business impact</td><td>"No systems were locked and production was not affected. A set of pump design files was copied out of the company; the technical report gives the exact volume."</td></tr>
<tr><td>Current status and residual risk</td><td>"The attacker's access was removed on April 6. Risk remains that the stolen designs are published or sold."</td></tr>
<tr><td>Why it happened</td><td>"Administrator passwords were exposed on ordinary computers."</td></tr>
<tr><td>Decisions and resources needed</td><td>"Approve the admin account separation project (estimated six weeks) and decide, with counsel, on customer notification."</td></tr>
</table>
<p>Writing rules for both:</p>
<ul>
<li><strong>Separate facts from assessments.</strong> Facts: "The firewall logged 2.3 GB sent from the workstation to one external address." Assessments: "We assess with high confidence that the upload was the archive of the staged project folder." State confidence and the basis for it.</li>
<li><strong>Be precise with time.</strong> UTC in the technical report; local time (here CDT) in the executive summary, labeled.</li>
<li><strong>No speculation and no blame.</strong> Do not guess at attribution or motive. Name roles and accounts, not personal failings.</li>
<li><strong>Watch legal words.</strong> "Breach" can have a legal meaning that triggers notification duties. Use "incident" unless counsel has decided otherwise.</li>
<li><strong>Define every acronym</strong> once in the executive summary, or avoid it.</li>
<li><strong>Make recommendations actionable:</strong> "Create separate workstation-admin accounts and deny domain admin logon to workstations by Group Policy (owner: IT operations, due 2027-05-31)," not "improve admin security."</li>
</ul>
<div class="callout"><strong>Exam tip:</strong> When a question asks what belongs in an executive summary, choose business impact, risk, status and decisions needed. Hashes, command lines and event IDs belong in the technical report or its appendices.</div>

<h4>A rewrite: from notes to report language</h4>
<p>Analyst notes are written fast. Report language is written to survive a hostile reader. Compare (rows 2 and 4 come from the February phishing case in the metrics example above):</p>
<table>
<tr><th>Draft</th><th>Report version</th><th>Why</th></tr>
<tr><td>"The hacker got in through a phishing email."</td><td>"On 2027-04-05 at 14:01:52 UTC, the user of KST-ENG-WS-012 downloaded SpecViewer_Setup.zip from specviewer-download.example (MFT Zone.Identifier). No email delivering the link has been found; the delivery path is unconfirmed."</td><td>States what the evidence shows and admits what it does not. "Phishing" was an assumption.</td></tr>
<tr><td>"They stole all our engineering data."</td><td>"About 2.3 GB was uploaded to one external address between 22:10 and 22:41 UTC (firewall). We assess with high confidence that it was the archive of 52 project files staged in C:\\Users\\Public\\tmp (MFT, Sysmon)."</td><td>Quantifies, cites sources, and labels the assessment and its confidence.</td></tr>
<tr><td>"The admin left his session open."</td><td>"A domain admin RDP session (logon type 10) remained disconnected but active on the workstation from 2027-04-02, leaving its credentials in memory."</td><td>Describes the condition, not the person. The fix is a control, not a reprimand.</td></tr>
<tr><td>"We stopped it fast."</td><td>"The first host was isolated 9 minutes after the alert; the last affected host 1 h 25 min after it."</td><td>Numbers with defined start and stop points.</td></tr>
</table>
<p>Read your draft once as the attacker's lawyer would: every sentence that cannot be traced to evidence is a weakness. Then read it once as the CEO would: every sentence that needs a security background to understand belongs in the technical report, not the summary.</p>

<h4>Closing the incident</h4>
<p>The incident commander closes an incident when agreed criteria are met, not when people get tired. Typical criteria: all known affected assets contained and eradicated or rebuilt; all exposed credentials reset; indicators hunted across the fleet with no new findings; restored systems validated and signed off by their owners; heightened monitoring in place for the agreed period; notifications decided by counsel and completed or scheduled; evidence secured with complete custody records; and the report drafted. Improvement actions do not have to be finished, but each must have an owner and a date on the tracked list.</p>

<h4>After the report: communication and sharing</h4>
<ul>
<li><strong>Internal communication</strong> goes through the communications role and is approved by the IC and legal: what staff need to know (for example, "do not install software from download sites; use the software portal") without operational details an insider could misuse.</li>
<li><strong>Customer and regulator communication</strong> is decided by counsel, using facts from your report. Precise times and scope in the technical report make these letters accurate.</li>
<li><strong>Indicator sharing</strong> helps others defend. Kestrel can share hashes, domains and IPs with an industry ISAC (Information Sharing and Analysis Center) or with CISA, usually in STIX format over TAXII feeds. Mark shared material with the <strong>Traffic Light Protocol (TLP)</strong>: TLP:RED (named recipients only), TLP:AMBER+STRICT (the recipient's organization only), TLP:AMBER (the recipient's organization and its clients, on a need-to-know basis), TLP:GREEN (the wider community), TLP:CLEAR (public).</li>
<li><strong>Detection engineering</strong> turns the incident into rules: an alert for svchost.exe without services.exe as its parent, for Sysmon event 2 on DLLs in ProgramData, for rclone's version information under any file name, and for domain admin accounts logging on to servers from ordinary workstations.</li>
</ul>

<h4>Bringing the week together</h4>
<p>Today's case file combines everything: the memory findings and the disk timeline from Wednesday, and new evidence from the file server, the backup server, a domain controller and the perimeter firewall. Work it the way you would a real incident. Build the full cross-host timeline first, then answer the tasks, then write. The questions the report must answer are always the same: how did they get in, what did they do, what did they take, how did we stop them, why did it work, and what are we changing so it does not happen again.</p>
<div class="callout"><strong>Analyst tip:</strong> Write the technical report first and the executive summary last. The summary is a distillation of findings you have already proven; writing it first tempts you to fit the evidence to a story.</div>
` },
      lab: {
        title: 'Before the lock: scope, contain and document the full case',
        intro: `<p>Thursday 2027-04-08, 09:00 CDT. Case KST-IR-2027-0406-01 is case #42 in Kestrel Case Manager. From Wednesday's memory and disk analysis you know the attacker entered through a fake installer on KST-ENG-WS-012, injected into svchost.exe (PID 7524), dumped LSASS, staged and uploaded engineering files with a renamed rclone, and created a service on KST-FS-01 with sc.exe. The containment and collection steps the team took are already logged on the case, with times.</p>
<p>Today you close the gaps and document everything. Kestrel EDR replays Tuesday from 16:41:30 UTC, 23 seconds after the alert, so you can read the file server and the foothold as they were and practise containment by the plan. Kestrel Search holds Tuesday's Windows event logs from KST-FS-01, KST-BKP-01 and the domain controllers (<code>index=wineventlog sourcetype=WinEventLog</code>) and the perimeter firewall log (<code>index=network sourcetype=pan:traffic</code>). Kestrel Terminal has the payload collected from KST-FS-01 as evidence item 04. All times are UTC unless marked CDT.</p>`,
        tools: [
          { id: 'cases', scenario: 'w13-before-the-lock', label: 'Open case #42 in Kestrel Case Manager' },
          { id: 'edr', scenario: 'w13-before-the-lock', label: 'Open the replay in Kestrel EDR' },
          { id: 'terminal', scenario: 'w13-ez', label: 'Open KST-IT-WS-014 (evidence item 04) in Kestrel Terminal' }
        ],
        search: { datasets: ['w13-kst-servers-winevent-2027-04-06', 'w13-kst-perimeter-fw-2027-04-06'], query: 'index=wineventlog sourcetype=WinEventLog | stats count BY host, LogName, EventCode', earliest: '04/06/2027:13:00:00', latest: '04/06/2027:19:00:00' },
        steps: [
          { text: 'Open case #42, assign it to yourself, and read the description, the completed tasks and the timeline. On Alerts, merge the MDR copy of EDR-77310 and the firewall threshold alert into the case.', min: 6 },
          { text: 'In Kestrel EDR, open detection EDR-77310 (Incidents) and read its Storyline from services.exe down. On the KST-FS-01 host page, find the service on the Persistence tab and the payload on the Files and registry tab, and hash it in Remote Shell. Answer task 1.', min: 7 },
          { text: 'In the Terminal, verify evidence item 04 against its collection record with Get-FileHash, then read it with strings.exe. Answer tasks 2 and 3.', min: 6 },
          { text: 'In Kestrel Search, read the 4624, 4625, 4776 and 7045 events on KST-FS-01, KST-BKP-01 and KST-DC-01 between 16:00 and 16:45 UTC. Answer tasks 4 to 6.', min: 9 },
          { text: 'In Search, separate C2, exfiltration and normal traffic from 10.10.30.42 in the firewall log, and total the bytes sent to the exfiltration destination. Answer task 7.', min: 7 },
          { text: 'Back in EDR, contain by the plan: isolate (Disconnect from network) KST-ENG-WS-012 and KST-FS-01 (servers need the IC\'s approval; do not kill PID 7524 before memory is captured). Read each rule message and your Activity log.', min: 5 },
          { text: 'In case #42, log your findings on the four Scope tasks, add the indicators as observables (IOC and Sighted where they apply), map the LSASS dump to ATT&CK, and work out dwell time and time to contain from the timeline and Wednesday\'s first execution. Answer tasks 8 to 10.', min: 10 },
          { text: 'Merge your Wednesday disk timeline into the case timeline, resolve the case with a summary that states both metrics, and open the Report view.', min: 5 }
        ],
        tasks: [
          { q: 'What is the name of the service the attacker created on KST-FS-01?', accept: ['KxSvc', 'kxsvc service'], hint: 'EDR, KST-FS-01, Persistence tab (Services), or the 7045 event in Search.', explain: 'KxSvc, a demand-start service running as LocalSystem whose binary path is cmd.exe /c vssadmin.exe delete shadows /all /quiet && C:\\Windows\\Temp\\kx.exe --encrypt D:\\Shares. The attacker created and started it remotely from KST-ENG-WS-012 with sc.exe (T1569.002 Service Execution). Because the two commands were chained with &&, the blocked vssadmin stopped kx.exe from ever running.' },
          { q: 'What are the first 8 hex characters of the SHA-256 of the payload the attacker copied to KST-FS-01 (evidence item 04)?', accept: ['602d5a21', '602d5a21b77cdbb4a676bd9e98eae39c85e1934c0e83d66d9b7f2dc7f4cd15ef'], hint: 'Get-FileHash on evidence\\item04\\kx.exe, then compare with item04-collection.txt and the hash from EDR Remote Shell.', explain: 'kx.exe hashes to 602D5A21... on the workstation, the same value recorded at collection and the same value the EDR reports for C:\\Windows\\Temp\\kx.exe on KST-FS-01. Three matching values prove the copy you analyze is the file the attacker planted. Add the hash to case #42 as an IOC and share it.' },
          { q: 'What file extension would kx.exe have added to encrypted files?', accept: ['.kxl', 'kxl'], hint: 'strings.exe on item 04, then Select-String for a short string that starts with a dot.', explain: 'The strings include .kxl, the ransom note name KXL_RESTORE.txt, the note text and a contact address, plus the shadow copy and recovery commands. It is the same extension the tabletop used on Monday, which is a fair test of how realistic the exercise was. The strings also say the files were copied before encryption: double extortion, which matters for notification.' },
          { q: 'Which account logged on to KST-FS-01 over the network from KST-ENG-WS-012 in the 30 minutes before the attacker\'s service was installed?', accept: ['adm_jsmith', 'kestrel\\adm_jsmith', 'corp\\adm_jsmith', 'adm_jsmith@corp.kestrelmfg.example'], hint: '4624 events on KST-FS-01 with IpAddress 10.10.30.42. The 7045 event gives the install time.', explain: 'The 4624 at 16:20:14 is a type 3 (network) logon by KESTREL\\adm_jsmith from KST-ENG-WS-012 (10.10.30.42), followed by 4672 special privileges, a 5140 to C$ at 16:36:01 and the kx.exe file at 16:36:02. That is the domain admin whose RDP session was left open on the workstation since 2 April. The earlier anovak logon at 15:40 was the robocopy staging.' },
          { q: 'Which authentication package did that logon use?', accept: ['NTLM', 'ntlmssp', 'ntlm v2', 'ntlmv2', 'microsoft_authentication_package_v1_0'], hint: 'Same 4624 event; also the 4776 on the domain controller.', explain: 'Authentication package NTLM, logon process NtLmSsp, and a matching 4776 credential validation on KST-DC-01 from workstation KST-ENG-WS-012. A domain admin authenticating with NTLM from an engineering workstation, an hour after an LSASS dump, fits pass-the-hash (T1550.002): the attacker used the stolen NT hash rather than a password. Normal admin access at Kestrel uses Kerberos.' },
          { q: 'On which server did the same account try to log on and fail?', accept: ['KST-BKP-01', 'kst-bkp-01.corp.kestrelmfg.example', '10.20.6.10', 'bkp-01'], hint: '4625 events for the account from task 4, by host.', explain: 'Three 4625 failures on KST-BKP-01 at 16:24 with status 0xC000015B: the account has not been granted that logon type there. The backup server denies network logon to domain admins, a hardening step that kept the backups out of the attacker\'s reach. Ransomware operators go after backups before encrypting; this control worked, and the report should say so.' },
          { q: 'How many bytes in total did 10.10.30.42 send to the exfiltration destination? (digits only)', accept: ['1916993162', '1,916,993,162', '1 916 993 162'], hint: 'The exfiltration destination is the one rclone (gfxsync.exe) connected to. Sum bytes_out for it.', explain: 'The three sessions to 203.0.113.93 sent 642,318,904 + 618,904,227 + 655,770,031 = 1,916,993,162 bytes (about 1.9 GB), matching the 1,861,442,617-byte eng_q1.7z archive plus protocol overhead. The 203.0.113.92 sessions are C2: small uploads and, at 15:31, about 65 MB downloaded, which matches the attacker tools appearing on disk at 15:31:44.' },
          { q: 'What is the ATT&CK technique ID for dumping LSASS memory with comsvcs.dll MiniDump?', accept: ['T1003.001', 't1003.001 lsass memory', 'os credential dumping: lsass memory'], hint: 'Credential Access, OS Credential Dumping, LSASS Memory sub-technique.', explain: 'T1003.001 OS Credential Dumping: LSASS Memory. The command rundll32.exe C:\\Windows\\System32\\comsvcs.dll, MiniDump 740 ... full uses a signed Windows DLL to dump process 740, which is lsass.exe in Tuesday\'s pslist. The EDR replay shows the same access to lsass.exe with 0x1FFFFF.' },
          { q: 'Dwell time: how many whole hours passed from the dropper\'s first execution to the EDR alert? (round down)', accept: ['26', '26 hours', 'twenty-six', 'twenty six', '26h'], hint: 'First execution 2027-04-05 14:03:41 UTC (Monday, from Wednesday\'s disk lab). The alert time is the first entry on case #42\'s timeline.', explain: 'From 2027-04-05 14:03:41 to 2027-04-06 16:41:07 UTC is 26 hours 37 minutes 26 seconds, so 26 whole hours. The implant then sat on the workstation for a full day; the attacker went hands-on on the afternoon of 04-06 (first C2 session in the firewall log at 15:17, quser at 15:22) and reached the file server about 80 minutes later. Alerting on the timestomp (Sysmon event 2) or the new scheduled task (4698) on Monday would have cut dwell time to minutes.' },
          { q: 'Time to contain: how many whole minutes passed from the EDR alert to the isolation of the last affected host? (round down)', accept: ['11', '11 minutes', 'eleven', '11m', '11 min'], hint: 'Case #42 timeline: the alert, then the isolation entries. Which host was isolated last?', explain: 'KST-FS-01 was isolated at 16:44:05 (2 min 58 s) but KST-ENG-WS-012, the attacker\'s foothold, was isolated at 16:52:40. Measured to the last affected host, time to contain is 11 min 33 s, so 11 minutes. The memory capture (16:47 to 16:52) explains the gap: a deliberate trade of a few minutes of exposure for volatile evidence, which the report should state.' }
        ]
      },
      check: { title: 'Week 13 exam', questions: [
        { q: 'A SOC analyst confirms ransomware behavior on a server at 02:10. According to the classic IR life cycle, which action belongs to containment, eradication and recovery rather than detection and analysis?', options: ['Reviewing the EDR process tree for the host', 'Isolating the server from the network', 'Deciding the incident severity', 'Correlating alerts in the SIEM'], answer: 1, explain: 'Isolation is containment. Reviewing evidence, correlating and setting severity are detection and analysis.' },
        { q: 'Under NIST SP 800-61 Rev. 3, which CSF 2.0 Function covers incident analysis, incident mitigation and incident response reporting and communication?', options: ['Detect', 'Recover', 'Govern', 'Respond'], answer: 3, explain: 'Respond includes incident management, incident analysis, incident response reporting and communication, and incident mitigation. Detect covers monitoring and adverse event analysis; Recover covers recovery plan execution and recovery communication.' },
        { q: 'Which CSF 2.0 Function would MOST directly include defining who has authority to approve shutting down a production line during an incident?', options: ['Protect', 'Detect', 'Recover', 'Govern'], answer: 3, explain: 'Govern covers roles, responsibilities, authorities and policy. Defining decision authority before an incident is a governance outcome.' },
        { q: 'During a SEV1, a local reporter calls a SOC analyst directly. What should the analyst do?', options: ['Take the reporter\'s details and route the call to the plan\'s communications lead', 'Confirm that an incident is under way but decline to share any technical details', 'Reply "no comment" and end the call before any further questions are asked', 'Ask the CISO to call the reporter back personally once containment is complete'], answer: 0, explain: 'Only the designated communications role speaks to media. Any statement from the SOC, including "no comment", can become a headline.' },
        { q: 'Which list follows RFC 3227\'s order of volatility from MOST to LEAST volatile?', options: ['Disk, memory, archival media, temporary file systems', 'Archival media, disk, memory, registers', 'Memory, temporary file systems, disk, archival media', 'Remote logs, disk, memory, temporary file systems'], answer: 2, explain: 'RFC 3227 lists registers and cache, then routing tables, process table and memory, then temporary file systems, disk, remote logging data, physical configuration, and archival media.' },
        { q: 'An evidence transfer log shows item 04 received by Analyst A at 10:00 and then released by Analyst B at 11:00. What is the problem?', options: ['No problem, since both analysts are on the SOC team and share the evidence locker', 'A custody gap: the item moved from A to B with no documented transfer', 'The log is invalid because hashes on evidence transfer forms must be MD5', 'The times must be recorded in UTC, so the entries are inadmissible as written'], answer: 1, explain: 'Each receiver must be the next releaser. An undocumented handoff is a break that must be explained in writing and can undermine the evidence.' },
        { q: 'Why do examiners record a SHA-256 hash of an evidence image at acquisition and again before analysis?', options: ['To compress the image', 'To decrypt BitLocker', 'To prove the image has not changed', 'To identify the operating system version on the image'], answer: 2, explain: 'Matching hashes show the evidence is unchanged since acquisition.' },
        { q: 'An analyst must image a laptop SSD for a case that may go to court and wants embedded case metadata, compression and built-in integrity checks. Which format fits BEST?', options: ['E01', 'Raw (dd)', 'ZIP', 'VHDX from KAPE'], answer: 0, explain: 'E01 stores case metadata, supports compression and includes checksums and a stored hash. Raw has none of these; KAPE VHDX is a triage collection, not a full image.' },
        { q: 'In Volatility 3, which plugin shows which process owns a connection to an external IP address?', options: ['windows.dlllist', 'windows.svcscan', 'windows.handles', 'windows.netscan'], answer: 3, explain: 'windows.netscan lists TCP and UDP endpoints with the owning PID and process name.' },
        { q: 'windows.pstree shows lsass.exe with PPID 588 (wininit.exe) and a second lsass.exe with PPID 4812 (explorer.exe). What is the BEST conclusion?', options: ['Both are normal; Windows runs a second LSASS instance for each interactive user', 'The second one is suspicious; real LSASS is a single child of wininit.exe', 'The first one is suspicious, because LSASS should be started by services.exe', 'Neither can be judged until the registry Run keys have been reviewed as well'], answer: 1, explain: 'There is exactly one legitimate lsass.exe, a child of wininit.exe. A second one launched from explorer.exe is masquerading malware.' },
        { q: 'Which Volatility 3 plugin is designed to find executable, writable, non-file-backed memory regions that may hold injected code?', options: ['windows.malfind', 'windows.pslist', 'windows.cmdline', 'windows.info'], answer: 0, explain: 'windows.malfind inspects VADs for private, executable regions (typically PAGE_EXECUTE_READWRITE) and shows their first bytes, such as an MZ header.' },
        { q: 'An analyst needs the SHA-1 hash and product name of an executable that has since been deleted from a workstation. Which artifact is MOST likely to provide both?', options: ['Prefetch', 'ShellBags', 'Amcache.hve', 'UserAssist'], answer: 2, explain: 'Amcache records the file path, SHA-1 and PE metadata such as product name and version, and survives deletion of the file.' },
        { q: 'MFTECmd shows a file whose Created0x10 is in 2020 with zero fractional seconds while Created0x30 is last week. Which ATT&CK technique does this suggest?', options: ['T1490 Inhibit System Recovery', 'T1070.006 Timestomp', 'T1053.005 Scheduled Task', 'T1567.002 Exfiltration to Cloud Storage'], answer: 1, explain: 'A $SI creation time earlier than $FN, with zeroed fractions, is the signature of timestomping.' },
        { q: 'Which KAPE command-line option names the compound target that decides what is collected?', options: ['--module', '--mdest', '--msource', '--target'], answer: 3, explain: '--target names the target or compound target (for example, KapeTriage). --module names processing modules; --msource and --mdest are module input and output folders.' },
        { q: 'A file server shows 40 files appearing with created times today but modified times months ago, all in C:\\PerfLogs\\Temp2. What is the MOST likely explanation?', options: ['Windows Update writing replacement system files to a cache', 'A user timestomping the files to backdate their modified times', 'Disk defragmentation moving the files and resetting created times', 'Files copied into a staging folder before exfiltration'], answer: 3, explain: 'Copied files keep their original modified time but get a new created time. A burst of them in an unused folder is classic local data staging (T1074.001).' },
        { q: 'An attacker is quiet, and the SOC has identified four compromised hosts and two stolen accounts. Leadership approves containment. Which approach BEST avoids tipping off the attacker?', options: ['Isolate all four hosts, disable both accounts and block known C2 in one coordinated window', 'Isolate one host per day, starting with the most critical, to limit business impact', 'Reset the two stolen passwords now and monitor the hosts before isolating them', 'Email the affected users asking them to log off so the hosts can be isolated cleanly'], answer: 0, explain: 'Simultaneous containment denies the attacker the chance to react. Piecemeal action warns them; emailing users may warn them too if mail is compromised.' },
        { q: 'Which statement BEST reflects good eradication practice after a workstation compromise involving stolen domain admin credentials?', options: ['Delete the malware and return the workstation; domain credentials live on the DC, not the host', 'Disable antivirus during cleanup so it does not lock or quarantine the files being removed', 'Rebuild the host, remove other persistence, reset exposed privileged credentials, hunt the fleet', 'Rebuild the workstation from a known-good image and close the incident once it is back in use'], answer: 2, explain: 'Eradication covers the host, the persistence, the credentials and the rest of the environment. Stolen privileged credentials must be reset.' },
        { q: 'A phishing payload ran at 08:00, the EDR alerted at 14:00, host A was isolated at 14:05 and host B, found during scoping, at 16:00. What is the time to contain measured to the last affected asset?', options: ['5 minutes', '2 hours', '6 hours', '8 hours'], answer: 1, explain: 'Time to contain runs from detection (14:00) to containment of the last affected asset (16:00): 2 hours. Six hours is the dwell time.' },
        { q: 'Which item belongs in the executive summary rather than the technical report?', options: ['The SHA-256 hashes of every malicious file found on the hosts', 'The Volatility 3 malfind output for the infected workstation', 'The business impact and the decisions leadership must make', 'The full list of Windows event IDs reviewed during analysis'], answer: 2, explain: 'Executives need impact, status, risk and decisions. Hashes, tool output and event IDs belong in the technical report and its appendices.' },
        { q: 'A lessons-learned meeting concludes "the administrator made a mistake by leaving his RDP session open." Why is this a weak root cause?', options: ['It blames a person instead of finding the process or control gap, so nothing systemic changes', 'It is too technical for the executives who will read the lessons-learned report', 'A root cause statement must name the attacker group responsible, not an employee', 'RDP is rarely involved in intrusions, so the open session is likely a coincidence'], answer: 0, explain: 'Blameless RCA asks why the process allowed it: no admin tiering, no session time limits, domain admin rights usable on workstations. Fixing those prevents the whole class of incident.' }
      ] },
      submit: {
        prompt: 'Portfolio deliverable: write the full incident report for case KST-IR-2027-0406-01 and a one-page executive summary. Start from the Report view of case #42 in Kestrel Case Manager. Technical report: summary; scope and evidence (with custody item numbers 01 to 04); cross-host timeline in UTC; findings by attack stage with ATT&CK IDs; indicators of compromise; response actions with times; dwell time and time to contain; root cause and contributing factors (five whys); at least five prioritized recommendations, each with an owner. Executive summary: for the CISO and executive team, in plain language and CDT, covering what happened, business impact (including how much KPA-4400 design data was taken), current status and residual risk, why it happened, and the decisions and notifications leadership must consider with General Counsel.',
        minWords: 350,
        rubric: ['Technical report covers every required section with accurate times, evidence and ATT&CK IDs', 'Findings separate facts from assessments and cite the supporting evidence and the tool it came from', 'Root cause is blameless and systemic, with specific, owned recommendations', 'Executive summary is plain-language, uses CDT, states impact, status, risk and decisions needed, and flags notification questions for counsel', 'Dwell time and time to contain are calculated and defined correctly'],
        portfolio: true
      }
    }
  ]
});
