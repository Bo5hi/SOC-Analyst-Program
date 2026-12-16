SOC_TOOLS.registerData('intel', 'w09-advisories', {
  title: 'Week 9: COPPER FOUNDRY and SLAG RIVER',
  today: '2027-03-09',
  intro: 'Tuesday 9 March 2027. The course advisory feed has delivered AA27-063A (COPPER FOUNDRY) and AA27-048A (SLAG RIVER). Both advisories are fictional, written for this course; they were not issued by CISA or any agency. The MFG-ISAC members feed carries an addendum for SLAG RIVER that has not been fetched yet. Build Kestrel\'s own SLAG RIVER event under the Kestrel MISP standard in the lab.',
  guideTitle: 'Lab checklist (Week 9 Day 2)',
  guide: [
    { text: 'Open both advisory events. Read the event reports, the ATT&CK clusters and the indicator lists.', check: 'opened' },
    { text: 'On Galaxies, compare the two advisories\' attack patterns: which clusters are attached to both events?', check: 'galaxies' },
    { text: 'Enable and fetch the MFG-ISAC members feed to receive the SLAG RIVER addendum. Note its TLP and distribution.', check: 'feed' },
    { text: 'Create Kestrel\'s SLAG RIVER event with the header the standard requires (info, date, threat level, analysis, distribution).', check: 'created' },
    { text: 'Add all 18 values: the 13 in event 101 (including its domain-ip object) and the 5 in the addendum, event 103 (Freetext import is fastest). Correct each type and category, and set the IDS flag under the Kestrel MISP standard. Watch for warninglist hits.', check: 'attr' },
    { text: 'Tag the event with the TLP of its most restricted content and the Admiralty ratings you chose, and attach the ATT&CK clusters from AA27-048A.', check: 'tlp' },
    { text: 'Publish, then open Download as... The CSV with the IDS flag on only is exactly the list you sweep for in Kestrel Search; the STIX 2.1 bundle shows how the same event travels to other platforms.', check: 'export' },
    { text: 'After the sweep, record the sighting for the real match on the right attribute.', check: 'sighting' }
  ],
  warninglists: [
    { name: 'Kestrel Manufacturing public IP addresses', type: 'cidr', description: 'Kestrel\'s own internet-facing addresses: egress 203.0.113.5, web server 203.0.113.10, VPN 203.0.113.12 and mail gateway 203.0.113.15.', values: ['203.0.113.5/32', '203.0.113.10/32', '203.0.113.12/32', '203.0.113.15/32'] },
    { name: 'Kestrel corporate domains', type: 'hostname', description: 'Kestrel\'s own domains.', values: ['kestrelmfg.example', 'kestrelmfg.onmicrosoft.com'] },
    { name: 'Kestrel approved software (software inventory hashes)', type: 'string', description: 'SHA-256 values of vendor-signed installers that IT has approved for use at Kestrel, exported from the software inventory. Includes RemoteDesk Pro 8.4.1, used by Plant 1 equipment vendors under exception EXC-031.', values: ['b8228a00d615efb6ab5ef04fb4bcaea3d4f96cc2d03ed5e905342e9417dd38c3', '73d1fa2b8673fc8bfaaf339d7dcd38114e1aaf3e1c1c17c48db304b5a6b3c3c1', 'e9391f75f84bd7b61eb8d3a7057a514f6453f177b594f3cd5ac43c832955e254'] }
  ],
  galaxy: [
    { id: 'copper-foundry', galaxy: 'threat-actor', name: 'COPPER FOUNDRY', description: 'Cyber espionage actor (fictional, course exercise) targeting U.S. manufacturers of pumps, valves and flow-control equipment since at least October 2026.', meta: { 'Actor type': 'Nation-state, assessed with moderate confidence', 'Motivation': 'Espionage: engineering drawings, CAD models, test data and bid documents', 'Targeted sectors': 'Industrial manufacturing (pumps, valves, flow control), United States', 'Source': 'AA27-063A (fictional)' } },
    { id: 'slag-river', galaxy: 'threat-actor', name: 'SLAG RIVER', description: 'Ransomware-as-a-service operation (fictional, course exercise). Affiliates use double extortion against manufacturing and logistics organizations.', stix_motivation: 'personal-gain', meta: { 'Actor type': 'Organized crime, ransomware-as-a-service affiliates', 'Motivation': 'Financial gain through double extortion', 'Targeted sectors': 'Manufacturing and logistics', 'Source': 'AA27-048A (fictional)' } },
    { id: 'wdsync', galaxy: 'malware', name: 'WDSYNC', description: 'COPPER FOUNDRY implant (wdsync.exe with module wdsvc.dll). Beacons over HTTPS every five minutes with a current Chrome user agent and runs as SYSTEM.', malware_types: ['remote-access-trojan'] },
    { id: 'isoload', galaxy: 'malware', name: 'ISOLOAD', description: 'SLAG RIVER loader DLL (isoload.dll) downloaded by PowerShell from a shortcut inside a mounted .iso.', malware_types: ['downloader'] },
    { id: 'slg-encryptor', galaxy: 'malware', name: 'SLAG RIVER encryptor', description: 'File-encrypting payload slg.exe run across servers after data theft.', malware_types: ['ransomware'] },
    { id: 'T1190', galaxy: 'mitre-attack-pattern', name: 'Exploit Public-Facing Application', tactic: 'Initial Access' },
    { id: 'T1133', galaxy: 'mitre-attack-pattern', name: 'External Remote Services', tactic: 'Initial Access, Persistence' },
    { id: 'T1078.002', galaxy: 'mitre-attack-pattern', name: 'Valid Accounts: Domain Accounts', tactic: 'Initial Access, Persistence' },
    { id: 'T1021.001', galaxy: 'mitre-attack-pattern', name: 'Remote Services: Remote Desktop Protocol', tactic: 'Lateral Movement' },
    { id: 'T1053.005', galaxy: 'mitre-attack-pattern', name: 'Scheduled Task/Job: Scheduled Task', tactic: 'Persistence, Execution' },
    { id: 'T1036.004', galaxy: 'mitre-attack-pattern', name: 'Masquerading: Masquerade Task or Service', tactic: 'Stealth' },
    { id: 'T1003.001', galaxy: 'mitre-attack-pattern', name: 'OS Credential Dumping: LSASS Memory', tactic: 'Credential Access' },
    { id: 'T1218.011', galaxy: 'mitre-attack-pattern', name: 'System Binary Proxy Execution: Rundll32', tactic: 'Stealth' },
    { id: 'T1071.001', galaxy: 'mitre-attack-pattern', name: 'Application Layer Protocol: Web Protocols', tactic: 'Command and Control' },
    { id: 'T1560.001', galaxy: 'mitre-attack-pattern', name: 'Archive Collected Data: Archive via Utility', tactic: 'Collection' },
    { id: 'T1567.002', galaxy: 'mitre-attack-pattern', name: 'Exfiltration Over Web Service: Exfiltration to Cloud Storage', tactic: 'Exfiltration' },
    { id: 'T1566.002', galaxy: 'mitre-attack-pattern', name: 'Phishing: Spearphishing Link', tactic: 'Initial Access' },
    { id: 'T1553.005', galaxy: 'mitre-attack-pattern', name: 'Subvert Trust Controls: Mark-of-the-Web Bypass', tactic: 'Defense Impairment' },
    { id: 'T1204.002', galaxy: 'mitre-attack-pattern', name: 'User Execution: Malicious File', tactic: 'Execution' },
    { id: 'T1059.001', galaxy: 'mitre-attack-pattern', name: 'Command and Scripting Interpreter: PowerShell', tactic: 'Execution' },
    { id: 'T1105', galaxy: 'mitre-attack-pattern', name: 'Ingress Tool Transfer', tactic: 'Command and Control' },
    { id: 'T1021.002', galaxy: 'mitre-attack-pattern', name: 'Remote Services: SMB/Windows Admin Shares', tactic: 'Lateral Movement' },
    { id: 'T1569.002', galaxy: 'mitre-attack-pattern', name: 'System Services: Service Execution', tactic: 'Execution' },
    { id: 'T1490', galaxy: 'mitre-attack-pattern', name: 'Inhibit System Recovery', tactic: 'Impact' },
    { id: 'T1486', galaxy: 'mitre-attack-pattern', name: 'Data Encrypted for Impact', tactic: 'Impact' },
    { id: 'T1564.008', galaxy: 'mitre-attack-pattern', name: 'Hide Artifacts: Email Hiding Rules', tactic: 'Stealth' },
    { id: 'T1557', galaxy: 'mitre-attack-pattern', name: 'Adversary-in-the-Middle', tactic: 'Credential Access, Collection' }
  ],
  events: [
    {
      id: 98, orgc: 'Kestrel SOC', org: 'Kestrel SOC', date: '2027-01-11', info: 'KST-1002: Invoice_88412.docm launched encoded PowerShell on a finance workstation',
      threat_level: 1, analysis: 2, distribution: 0, published: true, tags: ['tlp:amber', 'workflow:state="complete"'],
      galaxies: [{ cluster: 'T1204.002' }, { cluster: 'T1059.001' }],
      attributes: [
        { category: 'Payload delivery', type: 'email-src', value: 'billing@vendor-payments.example', to_ids: true },
        { category: 'Network activity', type: 'ip-dst', value: '198.51.100.201', to_ids: true, comment: 'Second-stage download' },
        { category: 'Payload delivery', type: 'filename', value: 'Invoice_88412.docm', to_ids: false }
      ]
    },
    {
      id: 99, orgc: 'Kestrel SOC', org: 'Kestrel SOC', date: '2027-02-18', info: 'Invoice overdue: AiTM credential phishing against Finance and Purchasing',
      threat_level: 1, analysis: 2, distribution: 0, published: true, tags: ['tlp:amber', 'workflow:state="complete"'],
      galaxies: [{ cluster: 'T1566.002' }, { cluster: 'T1557', comment: 'Kit relayed passwords and MFA, then replayed session tokens' }, { cluster: 'T1564.008', comment: 'Inbox rule hiding invoice and payment mail' }],
      attributes: [
        { category: 'Payload delivery', type: 'email-src', value: 'billing@brightline-steel.example', to_ids: true, comment: 'Look-alike of supplier brightlinesteel.example' },
        { category: 'Network activity', type: 'domain', value: 'brightline-steel.example', to_ids: true },
        { category: 'Network activity', type: 'domain', value: 'brightline-invoices.test', to_ids: true, comment: 'AiTM phishing host' },
        { category: 'Network activity', type: 'ip-src', value: '203.0.113.44', to_ids: true, comment: 'Attacker sign-ins with stolen sessions' },
        { category: 'Network activity', type: 'ip-src', value: '203.0.113.42', to_ids: true, comment: 'Sending server, first wave' },
        { category: 'Network activity', type: 'ip-src', value: '203.0.113.43', to_ids: true, comment: 'Sending server, second wave' },
        { category: 'Payload delivery', type: 'email-subject', value: 'Invoice overdue: INV-20417 final notice', to_ids: false }
      ]
    }
  ],
  feeds: [
    {
      id: 'advisories', name: 'Course advisories (fictional)', provider: 'Joint Advisory Program (fictional)', format: 'misp', url: 'https://advisories.course.example/misp/feed/', enabled: true, fetched: true, lastFetch: '2027-03-08 06:00', tag: 'tlp:clear',
      description: 'Advisories written for this course in the style of government cybersecurity advisories. They are not issued by any agency.',
      events: [
        {
          id: 101, orgc: 'Joint Advisory Program (fictional)', org: 'Kestrel SOC', date: '2027-02-17', info: 'AA27-048A: SLAG RIVER ransomware affiliates target manufacturing and logistics',
          threat_level: 1, analysis: 2, distribution: 3, published: true, tags: ['tlp:clear'],
          galaxies: [
            { cluster: 'slag-river' }, { cluster: 'isoload' }, { cluster: 'slg-encryptor' },
            { cluster: 'T1566.002', comment: 'Remittance-themed email with a link to an .iso' },
            { cluster: 'T1553.005', comment: 'Files inside the .iso lack MOTW' },
            { cluster: 'T1204.002', comment: 'User opens the .lnk' },
            { cluster: 'T1059.001', comment: 'Download cradle for the loader' },
            { cluster: 'T1105', comment: 'Loader and tools downloaded from actor servers' },
            { cluster: 'T1021.002', comment: 'PsExec copies itself over ADMIN$' },
            { cluster: 'T1569.002', comment: 'PsExec runs commands as a service' },
            { cluster: 'T1567.002', comment: 'rclone uploads before encryption' },
            { cluster: 'T1490', comment: 'vssadmin deletes shadow copies' },
            { cluster: 'T1486', comment: 'Encryptor run across servers' }
          ],
          report: 'AA27-048A (fictional, course exercise). Released 17 February 2027. Marking TLP:CLEAR.\n\nSummary. SLAG RIVER is a ransomware-as-a-service operation. Its affiliates are financially motivated and use double extortion: they steal data first, then encrypt systems and threaten to publish the data unless a ransom is paid. Since December 2026, affiliates have hit at least 23 manufacturing and logistics organizations. Recent intrusions began with phishing emails posing as supplier remittance notices.\n\nTechnical details. Emails from look-alike supplier domains carry a link to a disk image (.iso) file. When the user opens the image, Windows mounts it, and the files inside do not carry the Mark-of-the-Web, which avoids some warnings. A shortcut (.lnk) inside the image launches PowerShell, which downloads a loader DLL. Affiliates then move laterally with PsExec over administrative shares, install a legitimate commercial remote support tool (RemoteDesk Pro) for backup access, copy data to cloud storage with rclone, delete Volume Shadow Copies with vssadmin delete shadows /all /quiet, and run the encryptor.\n\nIndicators. The publisher marked every network and file indicator for detection. Review each against your own environment before deploying.',
          attributes: [
            { category: 'Network activity', type: 'ip-dst', value: '198.51.100.61', to_ids: true, comment: 'Loader C2 server' },
            { category: 'Network activity', type: 'ip-dst', value: '192.0.2.144', to_ids: true, comment: 'C2 server' },
            { category: 'Network activity', type: 'ip-dst', value: '198.51.100.140', to_ids: true, comment: 'vendor-remit.example was briefly hosted here. Shared hosting address used by hundreds of legitimate sites.' },
            { category: 'Network activity', type: 'domain', value: 'vendor-remit.example', to_ids: true, comment: 'Look-alike supplier domain that sends the phishing email' },
            { category: 'Payload delivery', type: 'url', value: 'https://docs-share-review.test/r/inv_0219.iso', to_ids: true, comment: 'Payload URL' },
            { category: 'Payload delivery', type: 'sha256', value: '2ea7e00208c47136b43fbb13915ad0c946b023672169471e801a20150f9ff90f', to_ids: true, comment: 'Loader DLL isoload.dll' },
            { category: 'Payload delivery', type: 'sha256', value: '39fac30cc8533379c7dcb2e1d10f91b8a5223de143bc77602caf9e426e1e729e', to_ids: true, comment: 'Encryptor slg.exe' },
            { category: 'Payload installation', type: 'sha256', value: 'b8228a00d615efb6ab5ef04fb4bcaea3d4f96cc2d03ed5e905342e9417dd38c3', to_ids: true, comment: 'RemoteDesk Pro 8.4.1 installer. Legitimate, vendor-signed file installed by affiliates.' },
            { category: 'Payload delivery', type: 'email-src', value: 'billing@vendor-remit.example', to_ids: true, comment: 'Phishing sender address' },
            { category: 'Payload delivery', type: 'email-subject', value: 'Remittance advice - payment confirmation', to_ids: true, comment: 'Email subject' },
            { category: 'External analysis', type: 'text', value: 'Lure is an .iso containing a .lnk that runs PowerShell', to_ids: false, comment: 'Description' }
          ],
          objects: [
            { name: 'domain-ip', meta: 'network', comment: 'Payload site and the address it resolved to', attributes: [
              { object_relation: 'domain', category: 'Network activity', type: 'domain', value: 'docs-share-review.test', to_ids: true, comment: 'Hosts the .iso payload' },
              { object_relation: 'ip', category: 'Network activity', type: 'ip-dst', value: '198.51.100.62', to_ids: true, comment: 'Hosts docs-share-review.test, the payload site' }
            ] }
          ],
          sightings: { 'docs-share-review.test': [{ type: 0, org: 'MFG-ISAC member (anonymized)', date: '2027-02-24', source: 'proxy' }] }
        },
        {
          id: 102, orgc: 'Joint Advisory Program (fictional)', org: 'Kestrel SOC', date: '2027-03-04', info: 'AA27-063A: COPPER FOUNDRY targets engineering data at U.S. industrial manufacturers',
          threat_level: 1, analysis: 2, distribution: 3, published: true, tags: ['tlp:clear'],
          galaxies: [
            { cluster: 'copper-foundry' }, { cluster: 'wdsync' },
            { cluster: 'T1190', comment: 'Exploits VPN appliance vulnerabilities' },
            { cluster: 'T1133', comment: 'Uses the victim\'s VPN' },
            { cluster: 'T1078.002', comment: 'Signs in with stuffed or stolen domain credentials' },
            { cluster: 'T1021.001', comment: 'RDP from the VPN pool to workstations' },
            { cluster: 'T1053.005', comment: 'SYSTEM task launching the implant' },
            { cluster: 'T1036.004', comment: 'Task names and folders imitate Windows tasks' },
            { cluster: 'T1003.001', comment: 'MiniDump of LSASS through comsvcs.dll' },
            { cluster: 'T1218.011', comment: 'rundll32.exe used to call comsvcs.dll' },
            { cluster: 'T1071.001', comment: 'HTTPS beacon every five minutes' },
            { cluster: 'T1560.001', comment: '7za.exe password-protected archives' },
            { cluster: 'T1567.002', comment: 'Renamed rclone uploads to cloud storage' }
          ],
          report: 'AA27-063A (fictional, course exercise). Released 4 March 2027. Marking TLP:CLEAR.\n\nSummary. Since at least October 2026, a cyber espionage actor tracked as COPPER FOUNDRY has targeted U.S. manufacturers of pumps, valves and flow-control equipment. The authoring organizations assess with moderate confidence that the actor operates on behalf of a foreign government and that its goal is to collect engineering drawings, CAD models, test data and bid documents. Seven victims in four states have been identified. The actor enters through remote access VPN appliances and then moves to engineering workstations and file servers. The actor changes its network infrastructure every few weeks, so the indicators in this advisory have a short useful life. Network defenders should prioritize hunting for the behaviors described below over blocking the listed indicators.\n\nInitial access. The actor exploits known vulnerabilities in internet-facing VPN appliances. Where appliances are patched, the actor signs in with valid domain credentials obtained from credential stuffing. VPN sessions typically start between 21:00 and 02:00 victim local time.\n\nLateral movement. From the VPN address pool, the actor uses RDP to reach engineering workstations.\n\nPersistence. The actor registers scheduled tasks inside new subfolders of \\Microsoft\\Windows\\ with names chosen to look like Windows maintenance tasks. The task runs as SYSTEM and launches a binary stored under C:\\ProgramData\\Microsoft\\. The task is registered by the compromised user account, not by SYSTEM or an installer.\n\nCredential access. The actor dumps LSASS memory with the built-in comsvcs.dll, for example rundll32.exe C:\\Windows\\System32\\comsvcs.dll, MiniDump <lsass PID> C:\\ProgramData\\Microsoft\\<folder>\\d.tmp full. Stolen credentials of IT administrators who previously signed in to the workstation are then used to reach file servers.\n\nCommand and control. The implant beacons over HTTPS every five minutes. It sends a hard-coded, current Google Chrome user-agent string so that its traffic blends in with normal browsing. The implant runs as SYSTEM.\n\nCollection and exfiltration. The actor stages files with the standalone 7-Zip binary (7za.exe) into password-protected archives, then uploads them to cloud storage with a renamed copy of rclone. The actor sets rclone\'s --user-agent option to the same Chrome string.\n\nIndicators of compromise were observed 15 October 2026 to 10 February 2027.\n\nDetection. Look for process access to lsass.exe from rundll32.exe, especially with comsvcs.dll in the call trace; scheduled tasks registered by user accounts under unfamiliar \\Microsoft\\Windows\\ subfolders; regular five-minute HTTPS connections made in SYSTEM context; and large outbound uploads from file servers at night.\n\nMitigations. Patch VPN appliances; require phishing-resistant MFA for remote access; enable LSA protection and Credential Guard; remove local administrator rights from standard users; restrict RDP from the VPN pool to approved jump hosts.',
          attributes: [
            { category: 'Network activity', type: 'ip-dst', value: '198.51.100.83', to_ids: true, comment: 'C2 server', first_seen: '2026-10-15', last_seen: '2027-02-10' },
            { category: 'Network activity', type: 'ip-dst', value: '198.51.100.84', to_ids: true, comment: 'C2 server', first_seen: '2026-10-15', last_seen: '2027-02-10' },
            { category: 'Network activity', type: 'ip-src', value: '203.0.113.65', to_ids: true, comment: 'VPN sign-in source', first_seen: '2026-10-15', last_seen: '2027-02-10' },
            { category: 'Network activity', type: 'ip-dst', value: '203.0.113.142', to_ids: true, comment: 'Exfiltration endpoint', first_seen: '2026-10-15', last_seen: '2027-02-10' },
            { category: 'Network activity', type: 'ip-dst', value: '203.0.113.143', to_ids: true, comment: 'Exfiltration endpoint', first_seen: '2026-10-15', last_seen: '2027-02-10' },
            { category: 'Network activity', type: 'domain', value: 'update-cdn-sync.test', to_ids: true, comment: 'C2', first_seen: '2026-10-15', last_seen: '2027-02-10' },
            { category: 'Network activity', type: 'domain', value: 'msupdate-telemetry.example', to_ids: true, comment: 'C2', first_seen: '2026-10-15', last_seen: '2027-02-10' },
            { category: 'Network activity', type: 'domain', value: 'cad-share-portal.example', to_ids: true, comment: 'Credential phishing page used against VPN users', first_seen: '2026-10-15', last_seen: '2027-02-10' }
          ],
          objects: [
            { name: 'file', meta: 'file', comment: 'Implant', attributes: [
              { object_relation: 'filename', category: 'Payload installation', type: 'filename', value: 'wdsync.exe', to_ids: false, comment: 'Name as given in the advisory' },
              { object_relation: 'sha256', category: 'Payload installation', type: 'sha256', value: '07994fb5f0cca993460617b93c8102992cc8898e622474685710341db4b7773c', to_ids: true, comment: 'wdsync.exe (implant)', first_seen: '2026-10-15', last_seen: '2027-02-10' }
            ] },
            { name: 'file', meta: 'file', comment: 'Implant module', attributes: [
              { object_relation: 'filename', category: 'Payload installation', type: 'filename', value: 'wdsvc.dll', to_ids: false, comment: 'Name as given in the advisory' },
              { object_relation: 'sha256', category: 'Payload installation', type: 'sha256', value: '88f4c3d84dd932320e72282af22d4cfaa7251aa41f81ceecc254375d932017a2', to_ids: true, comment: 'wdsvc.dll (implant module)', first_seen: '2026-10-15', last_seen: '2027-02-10' }
            ] }
          ]
        }
      ]
    },
    {
      id: 'mfg-isac', name: 'MFG-ISAC member sharing', provider: 'Manufacturing ISAC', format: 'misp', url: 'https://misp.mfg-isac.example/feeds/members/', enabled: false, fetched: false, tag: 'tlp:amber',
      description: 'Member-contributed events. Content is usually TLP:AMBER or TLP:GREEN; respect each event\'s marking.',
      events: [
        {
          id: 103, orgc: 'MFG-ISAC', org: 'Kestrel SOC', date: '2027-03-05', info: 'Addendum to AA27-048A: SLAG RIVER activity seen at members',
          threat_level: 1, analysis: 1, distribution: 1, published: true, tags: ['tlp:amber'],
          galaxies: [{ cluster: 'slag-river' }, { cluster: 'T1567.002', comment: 'rclone upload seen at a member' }],
          report: 'Members only, TLP:AMBER. Two members investigated SLAG RIVER intrusions in February. These values supplement AA27-048A. The member that observed the lure asked us to include its mail gateway address so others can correlate.',
          attributes: [
            { category: 'Network activity', type: 'ip-dst', value: '203.0.113.188', to_ids: true, comment: 'rclone upload destination seen at a member' },
            { category: 'Network activity', type: 'domain', value: 'slg-cdn.test', to_ids: true, comment: 'Loader C2 domain' },
            { category: 'Payload installation', type: 'filename', value: 'setup.exe', to_ids: true, comment: 'Name the affiliate gave the RemoteDesk installer' },
            { category: 'Network activity', type: 'user-agent', value: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/160.0.0.0 Safari/537.36', to_ids: true, comment: 'User agent sent by the loader; identical to current Chrome on Windows' },
            { category: 'Network activity', type: 'ip-src', value: '203.0.113.5', to_ids: true, comment: 'Egress address of a member mail gateway that received the lure' }
          ]
        }
      ]
    },
    {
      id: 'osint-domains', name: 'OSINT phishing and malware domains', provider: 'Open Domain Watch (fictional)', format: 'csv', url: 'https://feeds.domainwatch.example/daily.csv', enabled: true, fetched: false, tag: 'tlp:clear',
      description: 'Volunteer-reported domains, refreshed daily. Unrated source; expect stale entries.',
      events: [
        {
          id: 104, orgc: 'Open Domain Watch', org: 'Kestrel SOC', date: '2027-03-08', info: 'OSINT feed: phishing and malware domains, 2027-03-08', threat_level: 3, analysis: 2, distribution: 3, published: true,
          tags: ['tlp:clear', 'admiralty-scale:source-reliability="f"'],
          attributes: [
            { category: 'Network activity', type: 'domain', value: 'vendor-remit.example', to_ids: true, comment: 'Remittance-themed lures' },
            { category: 'Network activity', type: 'domain', value: 'docs-share-review.test', to_ids: true, comment: 'Serves disk images' },
            { category: 'Network activity', type: 'domain', value: 'cad-share-portal.example', to_ids: true, comment: 'Fake CAD license portal' },
            { category: 'Network activity', type: 'domain', value: 'brightline-invoices.test', to_ids: true, comment: 'Microsoft 365 credential phishing' },
            { category: 'Network activity', type: 'domain', value: 'parcel-track.test', to_ids: true, comment: 'Delivery-failure lures' },
            { category: 'Network activity', type: 'domain', value: 'invoice-viewer.test', to_ids: true, comment: 'Malware download' }
          ]
        }
      ]
    }
  ]
});
