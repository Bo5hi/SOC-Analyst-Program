SOC_TOOLS.registerData('soar', 'soar-tutorial', {
  title: 'Tutorial: risky sign-in triage',
  intro: 'Tuesday 12 January 2027, 14:00 UTC. Entra ID Protection raised six risky sign-in alerts in three minutes. Build a playbook that enriches each source IP, escalates high-risk sign-ins (P1 for VIPs), and sends or closes the rest based on how many failed sign-ins the SIEM has seen from that IP.',
  guideTitle: 'Tutorial walkthrough',
  guide: [
    { text: 'From the main menu open Investigation, Apps and Custom Lists. Note ThreatRep\'s limit of 4 requests per minute, which accounts are VIPs, and the SIEM field you can count.', check: 'looked' },
    { text: 'Back in the builder, confirm the trigger is "Entra ID risky sign-in".', check: 'trigger' },
    { text: 'Add an Enrich IP step with input $alert.src_ip. The step is named ip_rep, so its outputs are $ip_rep.score, $ip_rep.verdict and $ip_rep.status.', check: 'enrich' },
    { text: 'Add a Condition (or a Decision table) on $ip_rep.score >= 70.', check: 'condition' },
    { text: 'On the high-score branch, add Look up user with input $alert.user, then branch on $lookup_user.vip is true: Escalate P1 and Create case Critical for VIPs, Escalate P2 and Create case High for everyone else.', check: 'lookup' },
    { text: 'On the low-score branch, add Query SIEM count (field failed_signins.src_ip, value $alert.src_ip) and send 10 or more failures to the Tier 1 queue; close the rest. Fix anything the validator reports.', check: 'disposition' },
    { text: 'Run the playbook. Click T-05 and find the 429 response, the Retry-After value and how long the retry waited. Then look at T-06\'s 503.', check: 'log' },
    { text: 'Load the example playbook, set its Enrich IP retries to 0, run again and use the Change column to see which alert moved and why.', check: 'rerun' }
  ],
  alertTypes: [
    {
      id: 'risky-signin', name: 'Entra ID risky sign-in', columns: ['id', 'user', 'src_ip', 'country'],
      fields: [
        { key: 'user', kind: 'text', label: 'Short account name' },
        { key: 'upn', kind: 'text', label: 'User principal name' },
        { key: 'src_ip', kind: 'text', label: 'Sign-in source IP' },
        { key: 'country', kind: 'text', label: 'Country from geolocation' },
        { key: 'app', kind: 'text', label: 'Application signed in to' },
        { key: 'risk_level', kind: 'text', label: 'Entra ID risk level (low, medium, high)' },
        { key: 'mfa', kind: 'text', label: 'MFA result' }
      ]
    }
  ],
  lists: {
    'kestrel-egress': { name: 'Kestrel egress and VPN provider addresses', values: ['203.0.113.5', '203.0.113.12', '203.0.113.77'] }
  },
  services: [
    {
      id: 'threatrep', name: 'ThreatRep', kinds: ['ip', 'domain', 'url', 'hash'], ratePerMin: 4, latency: 700,
      notes: 'Shared plan key. 404 means the indicator is not in ThreatRep\'s database.',
      data: {
        ip: {
          '198.51.100.24': { score: 3, verdict: 'clean' },
          '192.0.2.88': { score: 88, verdict: 'malicious' },
          '203.0.113.77': { score: 10, verdict: 'clean' },
          '203.0.113.99': { score: 12, verdict: 'clean' }
        }
      },
      errors: { 'ip:203.0.113.99': { status: 503, times: 1, message: 'service unavailable' } }
    }
  ],
  directory: {
    users: {
      mreyes: { title: 'Buyer', department: 'Purchasing', vip: false, manager: 'tbrennan' },
      pnatarajan: { title: 'Chief Information Security Officer', department: 'Security', vip: true },
      tbrennan: { title: 'Chief Information Officer', department: 'IT', vip: true },
      dlang: { title: 'Accounts payable specialist', department: 'Finance', vip: false },
      rkim: { title: 'Engineering manager', department: 'Engineering', vip: false },
      jsmith: { title: 'IT operations', department: 'IT', vip: false },
      anovak: { title: 'Design engineer', department: 'Engineering', vip: false }
    }
  },
  siem: {
    index: 'index=entra sourcetype=kst:signin', latency: 2500,
    description: 'Counts events in Kestrel Search. failed_signins.src_ip counts failed sign-ins (result_type not 0) from an IP; signins.user counts all sign-ins for an account.',
    fields: ['failed_signins.src_ip', 'signins.user'],
    counts: {
      'failed_signins.src_ip=198.51.100.60': 2,
      'failed_signins.src_ip=198.51.100.24': 0,
      'failed_signins.src_ip=203.0.113.77': 0,
      'failed_signins.src_ip=203.0.113.99': 1,
      'failed_signins.src_ip=192.0.2.88': 31
    }
  },
  alerts: [
    { id: 'T-01', type: 'risky-signin', time: '2027-01-12T14:00:05Z', user: 'mreyes', upn: 'mreyes@kestrelmfg.example', src_ip: '198.51.100.24', country: 'US', app: 'Outlook', risk_level: 'low', mfa: 'satisfied (Authenticator)' },
    { id: 'T-02', type: 'risky-signin', time: '2027-01-12T14:00:12Z', user: 'pnatarajan', upn: 'pnatarajan@kestrelmfg.example', src_ip: '192.0.2.88', country: 'RO', app: 'OfficeHome', risk_level: 'high', mfa: 'approved after 9 denials' },
    { id: 'T-03', type: 'risky-signin', time: '2027-01-12T14:00:20Z', user: 'dlang', upn: 'dlang@kestrelmfg.example', src_ip: '203.0.113.77', country: 'NL', app: 'Teams', risk_level: 'medium', mfa: 'satisfied (token)' },
    { id: 'T-04', type: 'risky-signin', time: '2027-01-12T14:00:31Z', user: 'rkim', upn: 'rkim@kestrelmfg.example', src_ip: '192.0.2.88', country: 'RO', app: 'OfficeHome', risk_level: 'high', mfa: 'approved after 14 denials' },
    { id: 'T-05', type: 'risky-signin', time: '2027-01-12T14:00:40Z', user: 'jsmith', upn: 'jsmith@kestrelmfg.example', src_ip: '198.51.100.60', country: 'US', app: 'Azure Portal', risk_level: 'medium', mfa: 'satisfied (Authenticator)' },
    { id: 'T-06', type: 'risky-signin', time: '2027-01-12T14:03:10Z', user: 'anovak', upn: 'anovak@kestrelmfg.example', src_ip: '203.0.113.99', country: 'US', app: 'SharePoint Online', risk_level: 'low', mfa: 'satisfied (Authenticator)' }
  ],
  starter: { name: 'My risky sign-in playbook', trigger: 'risky-signin', steps: [] },
  example: {
    name: 'Risky sign-in triage (example)', trigger: 'risky-signin', seq: 20,
    steps: [
      { id: 'e1', type: 'action', action: 'enrich_ip', name: 'ip_rep', 'in': { value: '$alert.src_ip' }, opt: { service: 'threatrep', retries: 2 } },
      { id: 'e2', type: 'switch', name: 'triage', cases: [
        { label: 'Lookup failed', cond: { mode: 'all', clauses: [{ l: '$ip_rep.status', op: '==', r: 'error' }] }, steps: [
          { id: 'e3', type: 'action', action: 'queue_tier1', name: '', 'in': {}, opt: {} }
        ] },
        { label: 'High-risk IP', cond: { mode: 'all', clauses: [{ l: '$ip_rep.score', op: '>=', r: '70' }] }, steps: [
          { id: 'e4', type: 'action', action: 'lookup_user', name: 'who', 'in': { user: '$alert.user' }, opt: {} },
          { id: 'e5', type: 'if', name: 'is_vip', cond: { mode: 'all', clauses: [{ l: '$who.vip', op: 'is true', r: '' }] },
            then: [
              { id: 'e6', type: 'action', action: 'create_case', name: 'vip_case', 'in': {}, opt: { title: 'VIP risky sign-in: $alert.user from $alert.src_ip', severity: 'Critical', attach: true } },
              { id: 'e7', type: 'action', action: 'escalate', name: '', 'in': {}, opt: { priority: 'P1' } },
              { id: 'e8', type: 'action', action: 'notify', name: '', 'in': {}, opt: { channel: 'SOC manager (page)', message: 'P1: VIP $alert.user signed in from $alert.src_ip (ThreatRep score $ip_rep.score). Case $vip_case.case_id' } }
            ],
            'else': [
              { id: 'e9', type: 'action', action: 'create_case', name: 'user_case', 'in': {}, opt: { title: 'Risky sign-in: $alert.user from $alert.src_ip', severity: 'High', attach: true } },
              { id: 'e10', type: 'action', action: 'escalate', name: '', 'in': {}, opt: { priority: 'P2' } }
            ] }
        ] }
      ], def: [
        { id: 'e11', type: 'action', action: 'siem_count', name: 'failures', 'in': { value: '$alert.src_ip' }, opt: { field: 'failed_signins.src_ip', window: '24h' } },
        { id: 'e12', type: 'if', name: 'noisy', cond: { mode: 'all', clauses: [{ l: '$failures.count', op: '>=', r: '10' }] },
          then: [{ id: 'e13', type: 'action', action: 'queue_tier1', name: '', 'in': {}, opt: {} }],
          'else': [{ id: 'e14', type: 'action', action: 'close_alert', name: '', 'in': {}, opt: { reason: 'Low-risk sign-in' } }] }
      ] }
    ]
  }
});
