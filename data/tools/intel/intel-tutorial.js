SOC_TOOLS.registerData('intel', 'intel-tutorial', {
  title: 'Tutorial: events and correlation',
  today: '2027-01-12',
  intro: 'Tuesday 12 January 2027. Kestrel\'s platform holds an MFG-ISAC report about invoice-themed macro documents and the SOC\'s own record of alert KST-1002 from yesterday. A user also reported a DocuSign lookalike (KST-1005). Work through the walkthrough below.',
  guideTitle: 'Tutorial walkthrough',
  guide: [
    { text: 'Open event 42, Kestrel\'s own record of alert KST-1002, and read its attributes, tags and galaxy clusters.', check: 'opened' },
    { text: 'In the Related Events column, click the event number next to 198.51.100.201. You land on the ISAC event that holds the same value.', check: 'correlation' },
    { text: 'Use Event Actions, Search Attributes to look for vendor-payments[.]example (the defanged form is refanged for you).', check: 'search' },
    { text: 'On Sync Actions, List Feeds, enable "OSINT phishing domains" and choose Fetch and store. Go back to event 42: vendor-payments.example now correlates with two events.', check: 'feed' },
    { text: 'Add event: "Phishing: DocuSign lookalike kestre1-mfg.example (KST-1005)", distribution Your organisation only, threat level Medium.', check: 'created' },
    { text: 'Freetext import four lines: no-reply@kestre1-mfg.example, hxxps://kestre1-mfg[.]example/sign/login.php, kestre1-mfg.example and the subject Please review and sign: 2027 Benefits Enrollment. Check the suggested type of each row (the subject is not text, it is email-subject).', check: 'attr' },
    { text: 'Decide the IDS flag for each attribute. Leave it on for attacker-controlled values and turn it off for anything that would also match legitimate mail.', check: 'idsoff' },
    { text: 'Add the tag tlp:green so the event can be shared with the ISAC community, then attach the cluster T1566.002 Phishing: Spearphishing Link.', check: 'tlp' },
    { text: 'Publish the event. Kestrel requires a TLP tag first.', check: 'published' },
    { text: 'Open Download as... and compare the MISP JSON, the STIX 2.1 bundle (indicator objects for IDS attributes, observables for the rest) and the CSV list.', check: 'export' },
    { text: 'Three HR users received the lookalike. Open the OSINT feed event and add a sighting (thumbs up) on kestre1-mfg.example so other analysts know it reached Kestrel.', check: 'sighting' }
  ],
  warninglists: [
    { name: 'Kestrel Manufacturing public IP addresses', type: 'cidr', description: 'Kestrel\'s own internet-facing addresses: egress, web server, VPN and mail gateway.', values: ['203.0.113.5/32', '203.0.113.10/32', '203.0.113.12/32', '203.0.113.15/32'] },
    { name: 'Kestrel corporate domains', type: 'hostname', description: 'Kestrel\'s own domains. A Kestrel domain in an IOC list is victim data, not attacker infrastructure.', values: ['kestrelmfg.example', 'kestrelmfg.onmicrosoft.com'] }
  ],
  galaxy: [
    { id: 'T1566.001', galaxy: 'mitre-attack-pattern', name: 'Phishing: Spearphishing Attachment', tactic: 'Initial Access' },
    { id: 'T1566.002', galaxy: 'mitre-attack-pattern', name: 'Phishing: Spearphishing Link', tactic: 'Initial Access' },
    { id: 'T1204.002', galaxy: 'mitre-attack-pattern', name: 'User Execution: Malicious File', tactic: 'Execution' },
    { id: 'T1059.001', galaxy: 'mitre-attack-pattern', name: 'Command and Scripting Interpreter: PowerShell', tactic: 'Execution' },
    { id: 'T1105', galaxy: 'mitre-attack-pattern', name: 'Ingress Tool Transfer', tactic: 'Command and Control' }
  ],
  events: [
    {
      id: 41, orgc: 'MFG-ISAC', org: 'Kestrel SOC', date: '2027-01-08', info: 'Invoice-themed macro documents sent to accounts payable staff at Midwest manufacturers',
      threat_level: 2, analysis: 1, distribution: 1, published: true, tags: ['tlp:green', 'admiralty-scale:source-reliability="b"', 'admiralty-scale:information-credibility="2"'],
      galaxies: [{ cluster: 'T1566.001', comment: 'Invoice .docm attached to email' }, { cluster: 'T1204.002', comment: 'User enables macros' }, { cluster: 'T1059.001', comment: 'Hidden, encoded PowerShell download cradle' }],
      report: 'Two members report macro-enabled Word documents named like Invoice_88NNN.docm sent from a look-alike payments domain to accounts payable staff. The macro starts hidden, encoded PowerShell that downloads a second stage over HTTPS from 198.51.100.201.\n\nMembers should search proxy logs for the download IP and mail logs for the sender domain.',
      attributes: [
        { category: 'Payload delivery', type: 'email-src', value: 'billing@vendor-payments.example', to_ids: true, comment: 'Sender of the invoice lure', first_seen: '2027-01-06', last_seen: '2027-01-08' },
        { category: 'Network activity', type: 'domain', value: 'vendor-payments.example', to_ids: true, comment: 'Look-alike payments domain' },
        { category: 'Network activity', type: 'ip-dst', value: '198.51.100.201', to_ids: true, comment: 'Second-stage download server', first_seen: '2027-01-06', last_seen: '2027-01-08' },
        { category: 'Network activity', type: 'url', value: 'https://198.51.100.201/a', to_ids: true, comment: 'Download cradle URL decoded from the macro' },
        { category: 'Payload delivery', type: 'sha256', value: '420f3e60808b6630a78457617e6c03bb829c1aa69e83b7b63c7ac31f35e2a200', to_ids: true, comment: 'Macro document seen at a member (different file name per victim)' },
        { category: 'Payload delivery', type: 'email-subject', value: 'Invoice overdue - please remit', to_ids: false, comment: 'Subject varies by victim' }
      ]
    },
    {
      id: 42, orgc: 'Kestrel SOC', org: 'Kestrel SOC', date: '2027-01-11', info: 'KST-1002: Invoice_88412.docm launched encoded PowerShell on a finance workstation',
      threat_level: 1, analysis: 2, distribution: 0, published: true, tags: ['tlp:amber', 'workflow:state="complete"'],
      galaxies: [{ cluster: 'T1566.001' }, { cluster: 'T1204.002' }, { cluster: 'T1059.001' }, { cluster: 'T1105', comment: 'upd.dll downloaded to Temp' }],
      report: 'Alert KST-1002 (EDR, 2027-01-11 09:02 CST). WINWORD.EXE opened Invoice_88412.docm and launched powershell.exe -nop -w hidden -enc. The decoded command downloaded from 198.51.100.201 and wrote upd.dll to the user\'s Temp folder. Escalated to Tier 2; host isolated.',
      attributes: [
        { category: 'Payload delivery', type: 'email-src', value: 'billing@vendor-payments.example', to_ids: true, comment: 'First-time sender' },
        { category: 'Network activity', type: 'domain', value: 'vendor-payments.example', to_ids: true },
        { category: 'Network activity', type: 'ip-dst', value: '198.51.100.201', to_ids: true, comment: 'powershell.exe connected here; first seen in the environment' },
        { category: 'Payload delivery', type: 'filename', value: 'Invoice_88412.docm', to_ids: false, comment: 'Name changes per victim' },
        { category: 'Artifacts dropped', type: 'filename', value: 'upd.dll', to_ids: false, comment: 'Written to C:\\Users\\<user>\\AppData\\Local\\Temp' },
        { category: 'Internal reference', type: 'text', value: 'Victim host KST-FIN-WS-014, user dlang (Finance)', to_ids: false, comment: 'Victim data: never share outside Kestrel' }
      ],
      objects: [
        { name: 'file', meta: 'file', comment: 'The lure document', attributes: [
          { object_relation: 'filename', category: 'Payload delivery', type: 'filename', value: 'Invoice_88412.docm', to_ids: false },
          { object_relation: 'sha256', category: 'Payload delivery', type: 'sha256', value: '59f17816ddab5ff3e111d2bdb0c02a74d113aa1b3b4d40fb7d9b7dd48f54d84d', to_ids: true }
        ] }
      ],
      sightings: { '198.51.100.201': [{ type: 0, org: 'Kestrel SOC', date: '2027-01-11', source: 'EDR' }] }
    }
  ],
  feeds: [
    {
      id: 'osint-phish', name: 'OSINT phishing domains', provider: 'Open Phish Collective (fictional)', format: 'csv', url: 'https://feeds.phish-collective.example/daily.csv', enabled: false, fetched: false, tag: 'tlp:clear',
      description: 'Daily list of domains reported for phishing by volunteers. Unrated source.',
      events: [
        {
          id: 43, orgc: 'Open Phish Collective', org: 'Kestrel SOC', date: '2027-01-12', info: 'OSINT feed: phishing domains reported 2027-01-12', threat_level: 3, analysis: 2, distribution: 3, published: true,
          tags: ['tlp:clear', 'admiralty-scale:source-reliability="f"'],
          attributes: [
            { category: 'Network activity', type: 'domain', value: 'kestre1-mfg.example', to_ids: true, comment: 'Credential phishing, DocuSign theme' },
            { category: 'Network activity', type: 'url', value: 'https://kestre1-mfg.example/sign/login.php', to_ids: true, comment: 'Credential harvesting page' },
            { category: 'Network activity', type: 'domain', value: 'vendor-payments.example', to_ids: true, comment: 'Invoice lures' },
            { category: 'Network activity', type: 'domain', value: 'docs-sign-portal.test', to_ids: true, comment: 'Credential phishing' },
            { category: 'Network activity', type: 'domain', value: 'parcel-track.test', to_ids: true, comment: 'Delivery-failure lures' }
          ]
        }
      ]
    }
  ]
});
