SOC_TOOLS.registerData('scanner', 'w14-shift3-dmz', {
 "title": "Week 14 Shift 3: DMZ and CVE-2027-0000",
 "summary": "Wednesday 2027-04-14. Last week's DMZ scan and this morning's emergency scan of KST-VPN-01 under CHG-2321.",
 "week": 14,
 "intro": "CISA added CVE-2027-0000 (a fictional course placeholder) for Ridgeline SecureGate (a fictional product) to the KEV catalog on 2027-04-13. The vulnerability test for it reached the scanner feed the same evening.\n\nCHG-2321 is this morning's emergency scan of the DMZ from KST-VSCAN-01. Compare it with last week's routine DMZ scan, read what the scanner proved, and check whether any other DMZ host is affected. Times are UTC.",
 "note": "SecureGate is an appliance: the scanner cannot log in to it, so every result on 172.16.10.5 comes from remote checks.",
 "scanner": {
  "name": "KST-VSCAN-01",
  "ip": "10.20.5.40"
 },
 "clock": "2027-04-14T15:00:00Z",
 "credentials": [
  {
   "id": "ssh-svc_scan",
   "name": "svc_scan (SSH key)",
   "type": "ssh",
   "note": "Linux servers only."
  }
 ],
 "groups": [
  {
   "id": "dmz",
   "name": "DMZ",
   "targets": "172.16.10.0/24",
   "note": "Public web server and VPN appliance."
  }
 ],
 "exclusions": [
  {
   "target": "10.20.5.40",
   "reason": "The scanner itself"
  }
 ],
 "hosts": [
  {
   "ip": "172.16.10.5",
   "name": "kst-vpn-01.dmz.kestrelmfg.example",
   "os": "Ridgeline SecureGate OS 9.4 (appliance)",
   "family": "appliance",
   "alive": true,
   "ports": [
    [
     443,
     "tcp",
     "ssl/http",
     "Ridgeline SecureGate portal"
    ],
    [
     8443,
     "tcp",
     "ssl/http",
     "Ridgeline SecureGate admin console"
    ]
   ]
  },
  {
   "ip": "172.16.10.10",
   "name": "kst-web-01.dmz.kestrelmfg.example",
   "os": "Ubuntu 22.04 LTS",
   "family": "linux",
   "alive": true,
   "ports": [
    [
     22,
     "tcp",
     "ssh",
     "OpenSSH 8.9p1 Ubuntu 3ubuntu0.13"
    ],
    [
     80,
     "tcp",
     "http",
     "nginx 1.18.0 (Ubuntu)"
    ],
    [
     443,
     "tcp",
     "ssl/http",
     "nginx 1.18.0 (Ubuntu)"
    ]
   ]
  }
 ],
 "findings": [
  {
   "host": "172.16.10.5",
   "port": "443/tcp",
   "oid": "1.3.6.1.4.1.25623.1.0.914001",
   "name": "Ridgeline SecureGate OS Command Injection in Diagnostic API (CVE-2027-0000) - Active Check",
   "cvss": 9.3,
   "qod": 95,
   "solutionType": "VendorFix",
   "family": "Web application abuses",
   "method": "remote active check",
   "since": "2027-04-13",
   "summary": "Ridgeline SecureGate (fictional) 9.0 to 9.4.2 passes the target parameter of the unauthenticated /portal/api/v2/diag/ping endpoint to a shell. CVE-2027-0000 is a fictional course placeholder.",
   "insight": "Shell metacharacters in target are not filtered, so a remote unauthenticated attacker can run operating system commands on the appliance.",
   "result": "Sent: GET /portal/api/v2/diag/ping?target=127.0.0.1%3Becho%20vscan-7731%3Bid\nReceived (HTTP 200):\n  PING 127.0.0.1 (127.0.0.1): 56 data bytes\n  vscan-7731\n  uid=0(root) gid=0(root) groups=0(root)\nThe marker came back, so the injected commands ran on the appliance.",
   "solution": "Update to SecureGate 9.4.3 or later. Until then apply vendor mitigation SG-MIT-0413, which disables the diagnostic API. Because exploitation is reported in the wild (CISA KEV), also check the appliance for signs of compromise.",
   "cves": [
    "CVE-2027-0000"
   ],
   "refs": [
    "KEV listing 2027-04-13 (fictional entry)",
    "Vendor advisory SG-2027-04 (fictional)"
   ],
   "vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
   "scans": [
    "full",
    "full-cred"
   ]
  },
  {
   "host": "172.16.10.5",
   "port": "443/tcp",
   "oid": "1.3.6.1.4.1.25623.1.0.914002",
   "name": "Ridgeline SecureGate < 9.4.3 Multiple Vulnerabilities - Version Check",
   "cvss": 9.3,
   "qod": 80,
   "solutionType": "VendorFix",
   "family": "Product detection",
   "method": "remote banner check",
   "since": "2027-04-13",
   "summary": "The version reported by /portal/version.json is in the range affected by CVE-2027-0000 (fictional).",
   "result": "Installed version: 9.4.2\nFixed version:     9.4.3\nInstallation path / port: /portal on 443/tcp",
   "solution": "Update to 9.4.3 or later. A version check cannot see vendor mitigations: it keeps reporting until the firmware is updated.",
   "cves": [
    "CVE-2027-0000"
   ],
   "refs": [
    "Vendor advisory SG-2027-04 (fictional)"
   ],
   "scans": [
    "full",
    "full-cred"
   ]
  },
  {
   "host": "172.16.10.5",
   "port": "8443/tcp",
   "oid": "1.3.6.1.4.1.25623.1.0.914003",
   "name": "SSL/TLS: Certificate Signed Using a Weak Signature Algorithm (Self-Signed Factory Certificate)",
   "cvss": 5.3,
   "qod": 80,
   "solutionType": "Mitigation",
   "family": "SSL and TLS",
   "method": "remote check",
   "summary": "The admin console presents the factory self-signed certificate.",
   "result": "Subject: CN=securegate.local, O=Ridgeline\nIssuer: CN=securegate.local, O=Ridgeline (self-signed)",
   "solution": "Install a certificate from the Kestrel internal CA.",
   "cves": [],
   "refs": [],
   "scans": [
    "full",
    "full-cred"
   ]
  },
  {
   "host": "172.16.10.5",
   "port": "443/tcp",
   "oid": "1.3.6.1.4.1.25623.1.0.914004",
   "name": "Ridgeline SecureGate Detection",
   "cvss": 0,
   "qod": 80,
   "solutionType": "",
   "family": "Product detection",
   "method": "remote banner check",
   "summary": "Detects the SecureGate portal and reads its version.",
   "result": "Product: Ridgeline SecureGate SSL VPN\nVersion: 9.4.2\nConcluded from: /portal/version.json",
   "solution": "",
   "cves": [],
   "refs": [],
   "scans": [
    "full",
    "full-cred"
   ]
  },
  {
   "host": "172.16.10.10",
   "port": "443/tcp",
   "oid": "1.3.6.1.4.1.25623.1.0.910011",
   "name": "SSL/TLS: Deprecated TLSv1.0 and TLSv1.1 Protocol Detection",
   "cvss": 4.3,
   "qod": 98,
   "solutionType": "Mitigation",
   "family": "SSL and TLS",
   "method": "remote check",
   "summary": "The web server still accepts TLS 1.0 and 1.1.",
   "result": "Accepted: TLSv1.0, TLSv1.1",
   "solution": "Disable TLS 1.0 and 1.1 in nginx.",
   "cves": [],
   "refs": [],
   "scans": [
    "full",
    "full-cred"
   ]
  },
  {
   "host": "172.16.10.10",
   "port": "80/tcp",
   "oid": "1.3.6.1.4.1.25623.1.0.910104",
   "name": "Cleartext Transmission of Sensitive Information via HTTP",
   "cvss": 4.8,
   "qod": 80,
   "solutionType": "Workaround",
   "family": "Web application abuses",
   "method": "remote check",
   "summary": "A page with a form field is served over plain HTTP.",
   "result": "http://172.16.10.10/products/quote (input: email)",
   "solution": "Redirect all HTTP to HTTPS.",
   "cves": [],
   "refs": [],
   "scans": [
    "full",
    "full-cred"
   ]
  }
 ],
 "history": [
  {
   "id": "h1",
   "name": "Weekly DMZ scan",
   "policy": "full",
   "group": "dmz",
   "targets": "172.16.10.0/24",
   "exclusions": [
    "10.20.5.40"
   ],
   "creds": [],
   "alive": "default",
   "start": "2027-04-07T03:00:00Z",
   "end": "2027-04-07T03:22:00Z"
  },
  {
   "id": "h2",
   "name": "CHG-2321 emergency DMZ scan (CVE-2027-0000)",
   "policy": "full",
   "group": "dmz",
   "targets": "172.16.10.0/24",
   "exclusions": [
    "10.20.5.40"
   ],
   "creds": [],
   "alive": "default",
   "start": "2027-04-14T12:30:00Z",
   "end": "2027-04-14T12:58:00Z"
  }
 ]
});
