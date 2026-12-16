SOC_TOOLS.registerData('cvss', 'w12-findings40', {
 "title": "Week 12: the 40 findings",
 "summary": "CVSS 3.1 and 4.0 vectors for the 40 validated findings of the 2027-03-28 scan.",
 "week": 12,
 "intro": "These are the 40 validated findings from Week 12 Day 1 (scan of 2027-03-28), with the CVSS 3.1 vector the scanner used and the CVSS 4.0 vector from the vendor advisory. Open a finding to load both vectors, then switch between the 3.1 and 4.0 tabs.\n\nThings to try: confirm that each 3.1 Base score matches the scanner's number; find the vectors with AT:P, UI:A and impact only on subsequent systems; set MAV for the isolated test bench and see what a CVSS-BE score does; set E:U and watch the nomenclature change to CVSS-BT. Remember that the Base score describes the software, not where it is installed: VM-STD-04 is what turns these numbers into priorities.",
 "items": [
  {
   "id": "F-01",
   "title": "SSL VPN web portal pre-authentication command injection",
   "asset": "KST-VPN-01 (Critical, Internet-facing)",
   "v31": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
   "v40": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
   "note": "Scanner CVSS 3.1: 9.8. Type: CVE. EPSS 0.94312 (percentile 0.99854). KEV: yes, due 2027-04-02."
  },
  {
   "id": "F-02",
   "title": "Imaging agent unauthenticated remote code execution",
   "asset": "KST-IT-WS-019 (Low, Isolated)",
   "v31": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
   "v40": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H",
   "note": "Scanner CVSS 3.1: 10.0. Type: CVE. EPSS 0.02110 (percentile 0.87437). KEV: no."
  },
  {
   "id": "F-03",
   "title": "Mail server SSRF chained to remote code execution",
   "asset": "KST-EXCH-HYB-01 (High, Internet-facing)",
   "v31": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
   "v40": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
   "note": "Scanner CVSS 3.1: 9.8. Type: CVE. EPSS 0.89127 (percentile 0.99683). KEV: yes, due 2026-11-25."
  },
  {
   "id": "F-04",
   "title": "Kerberos KDC privilege escalation by any domain user",
   "asset": "KST-DC-01 (Critical, Internal)",
   "v31": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
   "v40": "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
   "note": "Scanner CVSS 3.1: 8.8. Type: CVE. EPSS 0.41200 (percentile 0.98187). KEV: yes, due 2027-03-16."
  },
  {
   "id": "F-05",
   "title": "HTTP/2 stream handling denial of service",
   "asset": "KST-WEB-01 (High, Internet-facing)",
   "v31": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
   "v40": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N",
   "note": "Scanner CVSS 3.1: 7.5. Type: CVE. EPSS 0.31840 (percentile 0.97629). KEV: no."
  },
  {
   "id": "F-06",
   "title": "Upload form accepts executable file types (web shell upload confirmed in testing)",
   "asset": "portal.kestrelmfg.example (High, Internet-facing)",
   "v31": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
   "v40": "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
   "note": "Scanner CVSS 3.1: 8.8. Type: Custom code. EPSS n/a. KEV: no."
  },
  {
   "id": "F-07",
   "title": "Database engine authenticated remote code execution",
   "asset": "KST-SQL-01 (Critical, Internal)",
   "v31": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
   "v40": "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
   "note": "Scanner CVSS 3.1: 8.8. Type: CVE. EPSS 0.08710 (percentile 0.94426). KEV: no."
  },
  {
   "id": "F-08",
   "title": "ERP application server unsafe deserialization",
   "asset": "KST-ERP-01 (Critical, Internal)",
   "v31": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
   "v40": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
   "note": "Scanner CVSS 3.1: 9.8. Type: CVE. EPSS 0.67233 (percentile 0.99196). KEV: no."
  },
  {
   "id": "F-09",
   "title": "Backup management console authentication bypass",
   "asset": "KST-BKP-01 (Critical, Internal)",
   "v31": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
   "v40": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
   "note": "Scanner CVSS 3.1: 9.8. Type: CVE. EPSS 0.71950 (percentile 0.99314). KEV: yes, due 2027-04-09."
  },
  {
   "id": "F-10",
   "title": "HMI runtime project-transfer service unauthenticated code execution",
   "asset": "KST-HMI-03 (Critical, Restricted)",
   "v31": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
   "v40": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
   "note": "Scanner CVSS 3.1: 9.8. Type: CVE. EPSS 0.18420 (percentile 0.96390). KEV: yes, due 2026-09-01."
  },
  {
   "id": "F-11",
   "title": "SMBv1 remote code execution (missing 2017 update)",
   "asset": "KST-FS-01 (High, Internal)",
   "v31": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
   "v40": "CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
   "note": "Scanner CVSS 3.1: 8.1. Type: CVE. EPSS 0.94877 (percentile 0.99874). KEV: yes, due 2022-05-03."
  },
  {
   "id": "F-12",
   "title": "SIEM web interface code execution through uploaded app (admin only)",
   "asset": "KST-SPLUNK-01 (High, Internal)",
   "v31": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H",
   "v40": "CVSS:4.0/AV:N/AC:L/AT:N/PR:H/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
   "note": "Scanner CVSS 3.1: 7.2. Type: CVE. EPSS 0.02500 (percentile 0.88672). KEV: no."
  },
  {
   "id": "F-13",
   "title": "TLS certificate on cluster API expired",
   "asset": "KST-ELASTIC-01 (High, Internal)",
   "v31": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
   "v40": "CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N",
   "note": "Scanner CVSS 3.1: 4.8. Type: Configuration. EPSS n/a. KEV: no."
  },
  {
   "id": "F-14",
   "title": "Linux kernel local privilege escalation",
   "asset": "KST-VSCAN-01 (Medium, Internal)",
   "v31": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
   "v40": "CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
   "note": "Scanner CVSS 3.1: 7.8. Type: CVE. EPSS 0.00890 (percentile 0.80355). KEV: no."
  },
  {
   "id": "F-15",
   "title": "Remote desktop service pre-authentication remote code execution",
   "asset": "KST-OT-JMP-01 (High, Internal)",
   "v31": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
   "v40": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
   "note": "Scanner CVSS 3.1: 9.8. Type: CVE. EPSS 0.52610 (percentile 0.98716). KEV: no."
  },
  {
   "id": "F-16",
   "title": "Office document remote code execution (user opens file)",
   "asset": "KST-FIN-WS-014 (Medium, Internal)",
   "v31": "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H",
   "v40": "CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:A/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
   "note": "Scanner CVSS 3.1: 7.8. Type: CVE. EPSS 0.57340 (percentile 0.98902). KEV: yes, due 2027-03-30."
  },
  {
   "id": "F-17",
   "title": "Browser engine use-after-free (drive-by page)",
   "asset": "KST-ENG-WS-007 (Medium, Internal)",
   "v31": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H",
   "v40": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
   "note": "Scanner CVSS 3.1: 8.8. Type: CVE. EPSS 0.29150 (percentile 0.97435). KEV: yes, due 2027-04-07."
  },
  {
   "id": "F-18",
   "title": "VPN client local privilege escalation",
   "asset": "KST-LT-0442 (Medium, Internal)",
   "v31": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
   "v40": "CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
   "note": "Scanner CVSS 3.1: 7.8. Type: CVE. EPSS 0.00420 (percentile 0.69751). KEV: no."
  },
  {
   "id": "F-19",
   "title": "PDF reader out-of-bounds write (crafted PDF)",
   "asset": "KST-HR-WS-003 (Medium, Internal)",
   "v31": "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H",
   "v40": "CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:A/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
   "note": "Scanner CVSS 3.1: 7.8. Type: CVE. EPSS 0.01870 (percentile 0.86558). KEV: no."
  },
  {
   "id": "F-20",
   "title": "Media player heap overflow (crafted media file)",
   "asset": "KST-ENG-WS-031 (Low, Internal)",
   "v31": "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H",
   "v40": "CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:A/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
   "note": "Scanner CVSS 3.1: 7.8. Type: CVE. EPSS 0.00210 (percentile 0.56884). KEV: no."
  },
  {
   "id": "F-21",
   "title": "TLS 1.0 and 1.1 enabled",
   "asset": "KST-WEB-01 (High, Internet-facing)",
   "v31": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
   "v40": "CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N",
   "note": "Scanner CVSS 3.1: 3.7. Type: Configuration. EPSS n/a. KEV: no."
  },
  {
   "id": "F-22",
   "title": "Stored cross-site scripting in support ticket form",
   "asset": "portal.kestrelmfg.example (High, Internet-facing)",
   "v31": "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N",
   "v40": "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N",
   "note": "Scanner CVSS 3.1: 5.4. Type: Custom code. EPSS n/a. KEV: no."
  },
  {
   "id": "F-23",
   "title": "Appliance management interface reachable from the internet",
   "asset": "KST-VPN-01 (Critical, Internet-facing)",
   "v31": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H",
   "v40": "CVSS:4.0/AV:N/AC:L/AT:N/PR:H/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
   "note": "Scanner CVSS 3.1: 7.2. Type: Configuration. EPSS n/a. KEV: no."
  },
  {
   "id": "F-24",
   "title": "Web framework path traversal discloses configuration files",
   "asset": "KST-WEB-01 (High, Internet-facing)",
   "v31": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
   "v40": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N",
   "note": "Scanner CVSS 3.1: 5.3. Type: CVE. EPSS 0.44700 (percentile 0.98363). KEV: yes, due 2027-04-14."
  },
  {
   "id": "F-25",
   "title": "Outdated Java runtime information disclosure",
   "asset": "KST-ERP-01 (Critical, Internal)",
   "v31": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
   "v40": "CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
   "note": "Scanner CVSS 3.1: 5.9. Type: CVE. EPSS 0.00710 (percentile 0.77164). KEV: no."
  },
  {
   "id": "F-26",
   "title": "Database TLS uses self-signed SHA-1 certificate",
   "asset": "KST-SQL-01 (Critical, Internal)",
   "v31": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
   "v40": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N",
   "note": "Scanner CVSS 3.1: 5.3. Type: Configuration. EPSS n/a. KEV: no."
  },
  {
   "id": "F-27",
   "title": "Backup agent TLS library memory disclosure",
   "asset": "KST-BKP-01 (Critical, Internal)",
   "v31": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
   "v40": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
   "note": "Scanner CVSS 3.1: 7.5. Type: CVE. EPSS 0.12090 (percentile 0.95432). KEV: no."
  },
  {
   "id": "F-28",
   "title": "Browser engine use-after-free (drive-by page)",
   "asset": "KST-OT-JMP-01 (High, Internal)",
   "v31": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H",
   "v40": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
   "note": "Scanner CVSS 3.1: 8.8. Type: CVE. EPSS 0.29150 (percentile 0.97435). KEV: yes, due 2027-04-07."
  },
  {
   "id": "F-29",
   "title": "Browser engine use-after-free (drive-by page)",
   "asset": "KST-LT-0442 (Medium, Internal)",
   "v31": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H",
   "v40": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
   "note": "Scanner CVSS 3.1: 8.8. Type: CVE. EPSS 0.29150 (percentile 0.97435). KEV: yes, due 2027-04-07."
  },
  {
   "id": "F-30",
   "title": "Mail header spoofing through crafted message",
   "asset": "KST-EXCH-HYB-01 (High, Internet-facing)",
   "v31": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:N",
   "v40": "CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:P/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
   "note": "Scanner CVSS 3.1: 5.3. Type: CVE. EPSS 0.00650 (percentile 0.75917). KEV: no."
  },
  {
   "id": "F-31",
   "title": "SSH server signal-handler race condition remote code execution",
   "asset": "KST-WEB-01 (High, Internet-facing)",
   "v31": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
   "v40": "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
   "note": "Scanner CVSS 3.1: 8.1. Type: CVE. EPSS 0.37020 (percentile 0.97955). KEV: no."
  },
  {
   "id": "F-32",
   "title": "VNC server accepts connections with no password",
   "asset": "KST-HMI-03 (Critical, Restricted)",
   "v31": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
   "v40": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
   "note": "Scanner CVSS 3.1: 9.8. Type: Configuration. EPSS n/a. KEV: no."
  },
  {
   "id": "F-33",
   "title": "Print spooler remote code execution by authenticated user",
   "asset": "KST-FS-01 (High, Internal)",
   "v31": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
   "v40": "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
   "note": "Scanner CVSS 3.1: 8.8. Type: CVE. EPSS 0.90210 (percentile 0.99708). KEV: yes, due 2027-01-05."
  },
  {
   "id": "F-34",
   "title": "Archive utility path traversal (crafted archive)",
   "asset": "KST-PUR-WS-002 (Medium, Internal)",
   "v31": "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H",
   "v40": "CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:A/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
   "note": "Scanner CVSS 3.1: 7.8. Type: CVE. EPSS 0.63480 (percentile 0.99097). KEV: yes, due 2026-10-27."
  },
  {
   "id": "F-35",
   "title": "Print spooler service running on a domain controller",
   "asset": "KST-DC-01 (Critical, Internal)",
   "v31": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
   "v40": "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
   "note": "Scanner CVSS 3.1: 8.8. Type: Configuration. EPSS n/a. KEV: no."
  },
  {
   "id": "F-36",
   "title": "Forwarder management port uses the default certificate",
   "asset": "KST-SPLUNK-01 (High, Internal)",
   "v31": "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
   "v40": "CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N",
   "note": "Scanner CVSS 3.1: 5.4. Type: Configuration. EPSS n/a. KEV: no."
  },
  {
   "id": "F-37",
   "title": "SAML response signature not validated in one login flow",
   "asset": "KST-VPN-01 (Critical, Internet-facing)",
   "v31": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
   "v40": "CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
   "note": "Scanner CVSS 3.1: 7.4. Type: CVE. EPSS 0.05230 (percentile 0.92308). KEV: no."
  },
  {
   "id": "F-38",
   "title": "JavaScript library DOM cross-site scripting",
   "asset": "KST-WEB-01 (High, Internet-facing)",
   "v31": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
   "v40": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N",
   "note": "Scanner CVSS 3.1: 6.1. Type: CVE. EPSS 0.01100 (percentile 0.82694). KEV: no."
  },
  {
   "id": "F-39",
   "title": "CAD viewer DLL search-order hijacking",
   "asset": "KST-ENG-WS-007 (Medium, Internal)",
   "v31": "CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H",
   "v40": "CVSS:4.0/AV:L/AC:H/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
   "note": "Scanner CVSS 3.1: 7.0. Type: CVE. EPSS 0.00150 (percentile 0.49227). KEV: no."
  },
  {
   "id": "F-40",
   "title": "SMB signing not required",
   "asset": "KST-DC-02 (Critical, Internal)",
   "v31": "CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
   "v40": "CVSS:4.0/AV:A/AC:H/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
   "note": "Scanner CVSS 3.1: 6.8. Type: Configuration. EPSS n/a. KEV: no."
  }
 ]
});
