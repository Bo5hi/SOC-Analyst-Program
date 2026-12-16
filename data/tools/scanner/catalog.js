SOC_TOOLS.registerCatalog('scanner', [
  { id: 'scan-tutorial', title: 'Tutorial: three hosts', week: 11, summary: 'Run each scan policy against three servers, compare credentialed and non-credentialed results, and write a false-positive override.' },
  { id: 'w11-kestrel', title: 'Week 11: Kestrel server scans', week: 11, summary: 'The 22 March discovery scan of 10.20.0.0/20 and the 23 March unauthenticated and authenticated scans of six servers.' },
  { id: 'w11-disputed', title: 'Week 11: Validate (disputed findings)', week: 11, summary: 'The February non-credentialed scan against this week\'s credentialed re-scan of 21 servers: compare, explain what is Gone and New, and record false positives with evidence.' },
  { id: 'w12-kestrel', title: 'Week 12: remediation, verification and exceptions', week: 12, summary: 'The 28 March scans of the DMZ, servers, endpoints and Plant 1 HMIs, a quick check of KST-ELASTIC-01 and the 30 March verification rescan.' },
  { id: 'w14-shift3-dmz', title: 'Week 14 Shift 3: DMZ and CVE-2027-0000', week: 14, summary: 'Last week\'s routine DMZ scan and the CHG-2321 emergency scan after a (fictional) KEV listing for the VPN appliance. Compare them and read what the active check proved.' }
]);
