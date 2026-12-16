SOC_TOOLS.registerData('attack', 'w01-coverage', {
  title: 'Week 1: Slatewing coverage layer',
  summary: 'The Slatewing technique profile and Kestrel\'s detection inventory as two layers. Find what the SOC can detect today and where the gaps are.',
  week: 1,
  intro: 'Kestrel\'s threat intelligence feed profiled Slatewing, a fictional financially motivated group that steals engineering data and then deploys ransomware. Marcus Chen wants to know how much of Slatewing\'s playbook the SOC can detect today. Two layers are loaded: the Slatewing profile (every technique scored 1, with the observed procedure as the comment) and the Kestrel detection inventory (rules with status Enabled are scored 1; rules in Testing or Disabled have a comment and a grey color but no score, because they do not count as coverage).\n\nWork it the way the lab asks: in the Slatewing tab, select each technique that has an Enabled rule and set its score to 2 in Technique Controls, comment the cells whose rule is Testing or Disabled, and use color setup so 1 and 2 are easy to tell apart. Then check your work on a new tab with Create Layer from Other Layers: score expression a > 0 and b > 0 scores the covered techniques 1, and a > 0 and b == 0 scores the gaps 1. Turn on show IDs in layer settings and sort Numerically Descending to read the results.',
  layers: [
    {
      name: 'Slatewing profile',
      description: 'Fictional group Slatewing: techniques from the Kestrel threat intelligence profile, Week 1 Day 3.',
      gradient: { min: 0, max: 2, colors: ['#ffffff', '#ffcc80', '#43a047'] },
      legend: [{ label: '1 = used by Slatewing', color: '#ffe6bf' }, { label: '2 = used and detected by an Enabled rule', color: '#43a047' }],
      techniques: [
        { id: 'T1566.001', score: 1, comment: 'Emails macro-enabled "purchase order" documents to purchasing staff' },
        { id: 'T1133', score: 1, comment: 'Logs in to VPN appliances with credentials bought from access brokers' },
        { id: 'T1204.002', score: 1, comment: 'Relies on the user enabling macros' },
        { id: 'T1059.001', score: 1, comment: 'Encoded PowerShell download cradle' },
        { id: 'T1053.005', score: 1, comment: 'Task named like a software updater, runs every 30 minutes' },
        { id: 'T1547.001', score: 1, comment: 'Adds a Run key under HKCU for the loader' },
        { id: 'T1685.005', score: 1, comment: 'Clears the Security log with wevtutil before leaving a host' },
        { id: 'T1003.001', score: 1, comment: 'Dumps LSASS with a renamed copy of a dumping tool' },
        { id: 'T1110.003', score: 1, comment: 'Sprays seasonal passwords against VPN and Microsoft 365' },
        { id: 'T1018', score: 1, comment: 'net view and ping sweeps of server subnets' },
        { id: 'T1082', score: 1, comment: 'Runs systeminfo on each new host' },
        { id: 'T1016', score: 1, comment: 'Runs ipconfig /all and route print' },
        { id: 'T1021.001', score: 1, comment: 'RDP with stolen admin credentials' },
        { id: 'T1021.002', score: 1, comment: 'Copies tools to ADMIN$ on servers' },
        { id: 'T1560.001', score: 1, comment: 'Password-protected 7-Zip archives of engineering drawings' },
        { id: 'T1071.001', score: 1, comment: 'HTTPS beacons to update-check.cdn-update.test' },
        { id: 'T1567.002', score: 1, comment: 'Uploads archives to a public cloud storage service' },
        { id: 'T1486', score: 1, comment: 'Ransomware deployed after exfiltration' },
        { id: 'T1490', score: 1, comment: 'Deletes volume shadow copies with vssadmin' }
      ]
    },
    {
      name: 'Kestrel detections',
      description: 'Kestrel detection inventory DR-01 to DR-10. Only Enabled rules are scored.',
      gradient: { min: 0, max: 1, colors: ['#ffffff', '#a5d6a7', '#2e7d32'] },
      legend: [{ label: 'Enabled rule (scored 1)', color: '#2e7d32' }, { label: 'Rule in Testing or Disabled (no score)', color: '#9e9e9e' }],
      techniques: [
        { id: 'T1566.001', score: 1, comment: 'DR-01 Email gateway: malicious attachment verdict. Status: Enabled' },
        { id: 'T1566.002', score: 1, comment: 'DR-02 Proxy: credential phishing URL clicked. Status: Enabled' },
        { id: 'T1059.001', score: 1, comment: 'DR-03 EDR: encoded PowerShell or download cradle. Status: Enabled' },
        { id: 'T1110.003', score: 1, comment: 'DR-04 SIEM: one source, failed logons to many accounts. Status: Enabled' },
        { id: 'T1053.005', score: 1, comment: 'DR-05 EDR: scheduled task created by Office or a script host. Status: Enabled' },
        { id: 'T1486', score: 1, comment: 'DR-06 EDR: mass file encryption behavior. Status: Enabled' },
        { id: 'T1003.001', color: '#9e9e9e', comment: 'DR-07 EDR: LSASS memory read by a non-system process. Status: Testing (logs only, no alert)' },
        { id: 'T1685.005', color: '#9e9e9e', comment: 'DR-08 SIEM: Security event log cleared (event ID 1102). Status: Disabled (broken in a log migration, never re-enabled)' },
        { id: 'T1490', score: 1, comment: 'DR-09 EDR: vssadmin delete shadows. Status: Enabled' },
        { id: 'T1078', score: 1, comment: 'DR-10 Entra ID: impossible travel. Status: Enabled' }
      ]
    }
  ]
});
