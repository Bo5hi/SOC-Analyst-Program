SOC_TOOLS.registerData('terminal', 'w11-nmap', {
 "flavor": "bash",
 "hostname": "kst-vscan-01",
 "fqdn": "kst-vscan-01.corp.kestrelmfg.example",
 "ip": "10.20.5.40",
 "domain": "corp.kestrelmfg.example",
 "user": "analyst",
 "utcOffset": -300,
 "tzName": "CDT",
 "uname": {
  "release": "5.15.0-131-generic",
  "version": "#141-Ubuntu SMP Fri Feb 12 10:21:30 UTC 2027"
 },
 "sudo": {
  "rule": "(root) NOPASSWD: /usr/bin/nmap"
 },
 "defaults": {
  "owner": "root",
  "group": "root",
  "mtime": "2027-03-01 09:00"
 },
 "title": "KST-VSCAN-01: discovery and scan planning",
 "now": "2027-03-23 02:52:00",
 "brief": "<p>You are on the scanner, KST-VSCAN-01 (10.20.5.40), on Monday evening 22 March. The full discovery scan finished at 21:47 CDT. Reconcile it against the CMDB with your own targeted Nmap scans, and stay inside the draft rules of engagement in <code>~/roe</code>. Start with <code>cat README.txt</code>.</p>",
 "motd": [
  "Welcome to Ubuntu 22.04.5 LTS (GNU/Linux 5.15.0-131-generic x86_64)",
  "",
  " KST-VSCAN-01  Vulnerability scanner  (Kestrel SOC)",
  " nmap runs through kst-scan-guard: targets are checked against SCAN-ROE-2027-03.",
  "",
  "Last login: Mon Mar 22 18:40:12 2027 from 10.10.40.21"
 ],
 "hints": [
  {
   "cmd": "cat README.txt",
   "note": "The exercises"
  },
  {
   "cmd": "head -1 scans/kst-servers-2027-03-22.nmap; tail -1 scans/kst-servers-2027-03-22.nmap",
   "note": "Command and totals of the saved scan"
  },
  {
   "cmd": "sudo nmap -sn 10.20.0.0/20 --exclude 10.20.5.40 -oG sweep.gnmap",
   "note": "Ping sweep, saved in greppable form"
  },
  {
   "cmd": "grep Up sweep.gnmap | cut -d\" \" -f2 | sort > live.txt",
   "note": "Live IPs to a file"
  },
  {
   "cmd": "cut -d, -f2 cmdb/cmdb-servers.csv | tail -n +2 | sort > cmdb.txt",
   "note": "CMDB IPs to a file"
  },
  {
   "cmd": "grep -v -x -f cmdb.txt live.txt",
   "note": "Live but not in the CMDB"
  },
  {
   "cmd": "sudo nmap -sV -p- 10.20.7.10",
   "note": "All ports and versions on one host"
  },
  {
   "cmd": "nmap -h",
   "note": "What this lab's nmap supports"
  }
 ],
 "data": {
  "net": [
   {
    "ip": "10.20.1.10",
    "name": "kst-dc-01.corp.kestrelmfg.example",
    "lat": "0.0048s",
    "down": "filtered",
    "ports": [
     [
      53,
      "domain",
      "Simple DNS Plus"
     ],
     [
      88,
      "kerberos-sec",
      "Microsoft Windows Kerberos (server time: 2027-03-23 00:04:11Z)"
     ],
     [
      135,
      "msrpc",
      "Microsoft Windows RPC"
     ],
     [
      139,
      "netbios-ssn",
      "Microsoft Windows netbios-ssn"
     ],
     [
      389,
      "ldap",
      "Microsoft Windows Active Directory LDAP (Domain: corp.kestrelmfg.example0., Site: Default-First-Site-Name)"
     ],
     [
      445,
      "microsoft-ds?",
      ""
     ],
     [
      464,
      "kpasswd5?",
      ""
     ],
     [
      593,
      "ncacn_http",
      "Microsoft Windows RPC over HTTP 1.0"
     ],
     [
      636,
      "ssl/ldap",
      "Microsoft Windows Active Directory LDAP (Domain: corp.kestrelmfg.example0., Site: Default-First-Site-Name)"
     ],
     [
      3268,
      "ldap",
      "Microsoft Windows Active Directory LDAP (Domain: corp.kestrelmfg.example0., Site: Default-First-Site-Name)"
     ],
     [
      3269,
      "ssl/ldap",
      "Microsoft Windows Active Directory LDAP (Domain: corp.kestrelmfg.example0., Site: Default-First-Site-Name)"
     ],
     [
      3389,
      "ms-wbt-server",
      "Microsoft Terminal Services"
     ],
     [
      5985,
      "http",
      "Microsoft HTTPAPI httpd 2.0 (SSDP/UPnP)"
     ],
     [
      9389,
      "mc-nmf",
      ".NET Message Framing"
     ],
     [
      49664,
      "msrpc",
      "Microsoft Windows RPC"
     ],
     [
      49665,
      "msrpc",
      "Microsoft Windows RPC"
     ],
     [
      49666,
      "msrpc",
      "Microsoft Windows RPC"
     ],
     [
      49667,
      "msrpc",
      "Microsoft Windows RPC"
     ],
     [
      49668,
      "msrpc",
      "Microsoft Windows RPC"
     ]
    ],
    "os": [
     "Warning: OSScan results may be unreliable because we could not find at least 1 open and 1 closed port",
     "Device type: general purpose",
     "Running (JUST GUESSING): Microsoft Windows 2022|2019|10 (91%)",
     "OS CPE: cpe:/o:microsoft:windows_server_2022 cpe:/o:microsoft:windows_server_2019 cpe:/o:microsoft:windows_10",
     "Aggressive OS guesses: Microsoft Windows Server 2022 (91%), Microsoft Windows Server 2019 (88%), Microsoft Windows 10 1909 - 21H2 (85%)",
     "No exact OS matches for host (test conditions non-ideal).",
     "Network Distance: 2 hops"
    ],
    "info": "Service Info: Host: KST-DC-01; OS: Windows; CPE: cpe:/o:microsoft:windows",
    "osName": "Microsoft Windows Server 2022",
    "win": "2022",
    "smb": "Message signing enabled and required",
    "titles": {
     "5985": "Not Found"
    }
   },
   {
    "ip": "10.20.1.11",
    "name": "kst-dc-02.corp.kestrelmfg.example",
    "lat": "0.0021s",
    "down": "filtered",
    "ports": [
     [
      53,
      "domain",
      "Simple DNS Plus"
     ],
     [
      88,
      "kerberos-sec",
      "Microsoft Windows Kerberos (server time: 2027-03-23 00:09:52Z)"
     ],
     [
      135,
      "msrpc",
      "Microsoft Windows RPC"
     ],
     [
      139,
      "netbios-ssn",
      "Microsoft Windows netbios-ssn"
     ],
     [
      389,
      "ldap",
      "Microsoft Windows Active Directory LDAP (Domain: corp.kestrelmfg.example0., Site: Default-First-Site-Name)"
     ],
     [
      445,
      "microsoft-ds?",
      ""
     ],
     [
      464,
      "kpasswd5?",
      ""
     ],
     [
      593,
      "ncacn_http",
      "Microsoft Windows RPC over HTTP 1.0"
     ],
     [
      636,
      "ssl/ldap",
      "Microsoft Windows Active Directory LDAP (Domain: corp.kestrelmfg.example0., Site: Default-First-Site-Name)"
     ],
     [
      3268,
      "ldap",
      "Microsoft Windows Active Directory LDAP (Domain: corp.kestrelmfg.example0., Site: Default-First-Site-Name)"
     ],
     [
      3269,
      "ssl/ldap",
      "Microsoft Windows Active Directory LDAP (Domain: corp.kestrelmfg.example0., Site: Default-First-Site-Name)"
     ],
     [
      3389,
      "ms-wbt-server",
      "Microsoft Terminal Services"
     ],
     [
      5985,
      "http",
      "Microsoft HTTPAPI httpd 2.0 (SSDP/UPnP)"
     ],
     [
      9389,
      "mc-nmf",
      ".NET Message Framing"
     ],
     [
      49664,
      "msrpc",
      "Microsoft Windows RPC"
     ],
     [
      49665,
      "msrpc",
      "Microsoft Windows RPC"
     ],
     [
      49666,
      "msrpc",
      "Microsoft Windows RPC"
     ],
     [
      49667,
      "msrpc",
      "Microsoft Windows RPC"
     ],
     [
      49668,
      "msrpc",
      "Microsoft Windows RPC"
     ]
    ],
    "os": [
     "Warning: OSScan results may be unreliable because we could not find at least 1 open and 1 closed port",
     "Device type: general purpose",
     "Running (JUST GUESSING): Microsoft Windows 2022|2019|10 (91%)",
     "OS CPE: cpe:/o:microsoft:windows_server_2022 cpe:/o:microsoft:windows_server_2019 cpe:/o:microsoft:windows_10",
     "Aggressive OS guesses: Microsoft Windows Server 2022 (91%), Microsoft Windows Server 2019 (88%), Microsoft Windows 10 1909 - 21H2 (85%)",
     "No exact OS matches for host (test conditions non-ideal).",
     "Network Distance: 2 hops"
    ],
    "info": "Service Info: Host: KST-DC-02; OS: Windows; CPE: cpe:/o:microsoft:windows",
    "osName": "Microsoft Windows Server 2022",
    "win": "2022",
    "smb": "Message signing enabled and required",
    "titles": {
     "5985": "Not Found"
    }
   },
   {
    "ip": "10.20.1.20",
    "name": "kst-ca-01.corp.kestrelmfg.example",
    "lat": "0.0087s",
    "down": "filtered",
    "ports": [
     [
      80,
      "http",
      "Microsoft IIS httpd 10.0"
     ],
     [
      135,
      "msrpc",
      "Microsoft Windows RPC"
     ],
     [
      139,
      "netbios-ssn",
      "Microsoft Windows netbios-ssn"
     ],
     [
      443,
      "ssl/http",
      "Microsoft IIS httpd 10.0"
     ],
     [
      445,
      "microsoft-ds?",
      ""
     ],
     [
      3389,
      "ms-wbt-server",
      "Microsoft Terminal Services"
     ],
     [
      5985,
      "http",
      "Microsoft HTTPAPI httpd 2.0 (SSDP/UPnP)"
     ],
     [
      49664,
      "msrpc",
      "Microsoft Windows RPC"
     ],
     [
      49665,
      "msrpc",
      "Microsoft Windows RPC"
     ],
     [
      49666,
      "msrpc",
      "Microsoft Windows RPC"
     ]
    ],
    "os": [
     "Warning: OSScan results may be unreliable because we could not find at least 1 open and 1 closed port",
     "Device type: general purpose",
     "Running (JUST GUESSING): Microsoft Windows 2022|2019|10 (91%)",
     "OS CPE: cpe:/o:microsoft:windows_server_2022 cpe:/o:microsoft:windows_server_2019 cpe:/o:microsoft:windows_10",
     "Aggressive OS guesses: Microsoft Windows Server 2022 (91%), Microsoft Windows Server 2019 (88%), Microsoft Windows 10 1909 - 21H2 (85%)",
     "No exact OS matches for host (test conditions non-ideal).",
     "Network Distance: 2 hops"
    ],
    "info": "Service Info: OS: Windows; CPE: cpe:/o:microsoft:windows",
    "osName": "Microsoft Windows Server 2022",
    "win": "2022",
    "smb": "Message signing enabled but not required",
    "titles": {
     "80": "IIS Windows Server",
     "443": "IIS Windows Server",
     "5985": "Not Found"
    }
   },
   {
    "ip": "10.20.2.20",
    "name": "kst-fs-01.corp.kestrelmfg.example",
    "lat": "0.0033s",
    "down": "filtered",
    "ports": [
     [
      135,
      "msrpc",
      "Microsoft Windows RPC"
     ],
     [
      139,
      "netbios-ssn",
      "Microsoft Windows netbios-ssn"
     ],
     [
      445,
      "microsoft-ds?",
      ""
     ],
     [
      3389,
      "ms-wbt-server",
      "Microsoft Terminal Services"
     ],
     [
      5985,
      "http",
      "Microsoft HTTPAPI httpd 2.0 (SSDP/UPnP)"
     ],
     [
      49664,
      "msrpc",
      "Microsoft Windows RPC"
     ],
     [
      49665,
      "msrpc",
      "Microsoft Windows RPC"
     ],
     [
      49666,
      "msrpc",
      "Microsoft Windows RPC"
     ]
    ],
    "os": [
     "Warning: OSScan results may be unreliable because we could not find at least 1 open and 1 closed port",
     "Device type: general purpose",
     "Running (JUST GUESSING): Microsoft Windows 2019|2016|10 (90%)",
     "OS CPE: cpe:/o:microsoft:windows_server_2019 cpe:/o:microsoft:windows_server_2016 cpe:/o:microsoft:windows_10",
     "Aggressive OS guesses: Microsoft Windows Server 2019 (90%), Microsoft Windows Server 2016 (87%), Microsoft Windows 10 1709 - 1909 (85%)",
     "No exact OS matches for host (test conditions non-ideal).",
     "Network Distance: 2 hops"
    ],
    "info": "Service Info: OS: Windows; CPE: cpe:/o:microsoft:windows",
    "osName": "Microsoft Windows Server 2019",
    "win": "2019",
    "smb": "Message signing enabled but not required",
    "titles": {
     "5985": "Not Found"
    }
   },
   {
    "ip": "10.20.2.30",
    "name": "kst-sql-01.corp.kestrelmfg.example",
    "lat": "0.0055s",
    "down": "filtered",
    "ports": [
     [
      135,
      "msrpc",
      "Microsoft Windows RPC"
     ],
     [
      139,
      "netbios-ssn",
      "Microsoft Windows netbios-ssn"
     ],
     [
      445,
      "microsoft-ds?",
      ""
     ],
     [
      1433,
      "ms-sql-s",
      "Microsoft SQL Server 2019 15.00.2000.00; RTM"
     ],
     [
      3389,
      "ms-wbt-server",
      "Microsoft Terminal Services"
     ],
     [
      5985,
      "http",
      "Microsoft HTTPAPI httpd 2.0 (SSDP/UPnP)"
     ],
     [
      49664,
      "msrpc",
      "Microsoft Windows RPC"
     ],
     [
      49665,
      "msrpc",
      "Microsoft Windows RPC"
     ],
     [
      49666,
      "msrpc",
      "Microsoft Windows RPC"
     ]
    ],
    "os": [
     "Warning: OSScan results may be unreliable because we could not find at least 1 open and 1 closed port",
     "Device type: general purpose",
     "Running (JUST GUESSING): Microsoft Windows 2022|2019|10 (91%)",
     "OS CPE: cpe:/o:microsoft:windows_server_2022 cpe:/o:microsoft:windows_server_2019 cpe:/o:microsoft:windows_10",
     "Aggressive OS guesses: Microsoft Windows Server 2022 (91%), Microsoft Windows Server 2019 (88%), Microsoft Windows 10 1909 - 21H2 (85%)",
     "No exact OS matches for host (test conditions non-ideal).",
     "Network Distance: 2 hops"
    ],
    "info": "Service Info: OS: Windows; CPE: cpe:/o:microsoft:windows",
    "osName": "Microsoft Windows Server 2022",
    "win": "2022",
    "smb": "Message signing enabled but not required",
    "titles": {
     "5985": "Not Found"
    }
   },
   {
    "ip": "10.20.2.40",
    "name": "kst-exch-hyb-01.corp.kestrelmfg.example",
    "lat": "0.0021s",
    "down": "filtered",
    "ports": [
     [
      25,
      "smtp",
      "Microsoft Exchange smtpd"
     ],
     [
      80,
      "http",
      "Microsoft IIS httpd 10.0"
     ],
     [
      135,
      "msrpc",
      "Microsoft Windows RPC"
     ],
     [
      139,
      "netbios-ssn",
      "Microsoft Windows netbios-ssn"
     ],
     [
      443,
      "ssl/https",
      ""
     ],
     [
      445,
      "microsoft-ds?",
      ""
     ],
     [
      587,
      "smtp",
      "Microsoft Exchange smtpd"
     ],
     [
      3389,
      "ms-wbt-server",
      "Microsoft Terminal Services"
     ],
     [
      5985,
      "http",
      "Microsoft HTTPAPI httpd 2.0 (SSDP/UPnP)"
     ],
     [
      49664,
      "msrpc",
      "Microsoft Windows RPC"
     ],
     [
      49665,
      "msrpc",
      "Microsoft Windows RPC"
     ],
     [
      49666,
      "msrpc",
      "Microsoft Windows RPC"
     ],
     [
      49667,
      "msrpc",
      "Microsoft Windows RPC"
     ]
    ],
    "os": [
     "Warning: OSScan results may be unreliable because we could not find at least 1 open and 1 closed port",
     "Device type: general purpose",
     "Running (JUST GUESSING): Microsoft Windows 2019|2016|10 (90%)",
     "OS CPE: cpe:/o:microsoft:windows_server_2019 cpe:/o:microsoft:windows_server_2016 cpe:/o:microsoft:windows_10",
     "Aggressive OS guesses: Microsoft Windows Server 2019 (90%), Microsoft Windows Server 2016 (87%), Microsoft Windows 10 1709 - 1909 (85%)",
     "No exact OS matches for host (test conditions non-ideal).",
     "Network Distance: 2 hops"
    ],
    "info": "Service Info: Host: KST-EXCH-HYB-01.corp.kestrelmfg.example; OS: Windows; CPE: cpe:/o:microsoft:windows",
    "osName": "Microsoft Windows Server 2019",
    "win": "2019",
    "smb": "Message signing enabled but not required",
    "titles": {
     "80": "Did not follow redirect to https://kst-exch-hyb-01.corp.kestrelmfg.example/owa/",
     "443": "Outlook",
     "5985": "Not Found"
    }
   },
   {
    "ip": "10.20.2.60",
    "name": "kst-wsus-01.corp.kestrelmfg.example",
    "lat": "0.0019s",
    "down": "filtered",
    "ports": [
     [
      135,
      "msrpc",
      "Microsoft Windows RPC"
     ],
     [
      139,
      "netbios-ssn",
      "Microsoft Windows netbios-ssn"
     ],
     [
      445,
      "microsoft-ds?",
      ""
     ],
     [
      3389,
      "ms-wbt-server",
      "Microsoft Terminal Services"
     ],
     [
      5985,
      "http",
      "Microsoft HTTPAPI httpd 2.0 (SSDP/UPnP)"
     ],
     [
      8530,
      "http",
      "Microsoft IIS httpd 10.0"
     ],
     [
      8531,
      "ssl/http",
      "Microsoft IIS httpd 10.0"
     ],
     [
      49664,
      "msrpc",
      "Microsoft Windows RPC"
     ],
     [
      49665,
      "msrpc",
      "Microsoft Windows RPC"
     ],
     [
      49666,
      "msrpc",
      "Microsoft Windows RPC"
     ]
    ],
    "os": [
     "Warning: OSScan results may be unreliable because we could not find at least 1 open and 1 closed port",
     "Device type: general purpose",
     "Running (JUST GUESSING): Microsoft Windows 2019|2016|10 (90%)",
     "OS CPE: cpe:/o:microsoft:windows_server_2019 cpe:/o:microsoft:windows_server_2016 cpe:/o:microsoft:windows_10",
     "Aggressive OS guesses: Microsoft Windows Server 2019 (90%), Microsoft Windows Server 2016 (87%), Microsoft Windows 10 1709 - 1909 (85%)",
     "No exact OS matches for host (test conditions non-ideal).",
     "Network Distance: 2 hops"
    ],
    "info": "Service Info: OS: Windows; CPE: cpe:/o:microsoft:windows",
    "osName": "Microsoft Windows Server 2019",
    "win": "2019",
    "smb": "Message signing enabled but not required",
    "titles": {
     "5985": "Not Found",
     "8530": "IIS Windows Server",
     "8531": "IIS Windows Server"
    },
    "certs": {
     "8531": {
      "subject": "commonName=kst-wsus-01.corp.kestrelmfg.example",
      "san": "DNS:kst-wsus-01.corp.kestrelmfg.example",
      "issuer": "commonName=Kestrel Issuing CA 01/domainComponent=corp/domainComponent=kestrelmfg/domainComponent=example",
      "type": "rsa",
      "bits": 2048,
      "alg": "sha256WithRSAEncryption",
      "from": "2025-03-19T14:02:11",
      "to": "2027-03-19T14:02:11"
     }
    }
   },
   {
    "ip": "10.20.2.70",
    "name": "kst-lic-01.corp.kestrelmfg.example",
    "lat": "0.0040s",
    "down": "filtered",
    "ports": [],
    "os": [],
    "info": "",
    "osName": "",
    "noping": true,
    "win": "2019"
   },
   {
    "ip": "10.20.3.15",
    "name": "kst-splunk-01.corp.kestrelmfg.example",
    "lat": "0.0041s",
    "down": "closed",
    "ports": [
     [
      22,
      "ssh",
      "OpenSSH 8.7 (protocol 2.0)"
     ],
     [
      8000,
      "http",
      "Splunkd httpd"
     ],
     [
      8089,
      "ssl/http",
      "Splunkd httpd"
     ],
     [
      9997,
      "unknown",
      ""
     ]
    ],
    "os": [
     "Device type: general purpose",
     "Running: Linux 4.X|5.X",
     "OS CPE: cpe:/o:linux:linux_kernel:4 cpe:/o:linux:linux_kernel:5",
     "OS details: Linux 4.15 - 5.19",
     "Network Distance: 2 hops"
    ],
    "info": "",
    "osName": "Linux 4.15 - 5.19",
    "titles": {
     "8000": "Site doesn't have a title (text/html; charset=UTF-8)."
    },
    "certs": {
     "8089": {
      "subject": "commonName=SplunkServerDefaultCert/organizationName=SplunkUser",
      "san": "",
      "issuer": "commonName=SplunkCommonCA/organizationName=Splunk/stateOrProvinceName=CA/countryName=US",
      "type": "rsa",
      "bits": 2048,
      "alg": "sha256WithRSAEncryption",
      "from": "2026-02-10T09:12:44",
      "to": "2029-02-09T09:12:44"
     }
    }
   },
   {
    "ip": "10.20.3.16",
    "name": "kst-elastic-01.corp.kestrelmfg.example",
    "lat": "0.0049s",
    "down": "closed",
    "ports": [
     [
      22,
      "ssh",
      "OpenSSH 8.9p1 Ubuntu 3ubuntu0.13 (Ubuntu Linux; protocol 2.0)"
     ],
     [
      5601,
      "esmagent?",
      ""
     ],
     [
      9200,
      "ssl/http",
      "Elasticsearch REST API 8.12.2"
     ]
    ],
    "os": [
     "Device type: general purpose",
     "Running: Linux 4.X|5.X",
     "OS CPE: cpe:/o:linux:linux_kernel:4 cpe:/o:linux:linux_kernel:5",
     "OS details: Linux 4.15 - 5.19",
     "Network Distance: 2 hops"
    ],
    "info": "Service Info: OS: Linux; CPE: cpe:/o:linux:linux_kernel",
    "osName": "Linux 4.15 - 5.19",
    "titles": {
     "9200": "Site doesn't have a title (application/json; charset=UTF-8)."
    }
   },
   {
    "ip": "10.20.3.20",
    "name": "kst-nsm-01.corp.kestrelmfg.example",
    "lat": "0.0070s",
    "down": "closed",
    "ports": [
     [
      22,
      "ssh",
      "OpenSSH 8.9p1 Ubuntu 3ubuntu0.13 (Ubuntu Linux; protocol 2.0)"
     ]
    ],
    "os": [
     "Device type: general purpose",
     "Running: Linux 4.X|5.X",
     "OS CPE: cpe:/o:linux:linux_kernel:4 cpe:/o:linux:linux_kernel:5",
     "OS details: Linux 4.15 - 5.19",
     "Network Distance: 2 hops"
    ],
    "info": "Service Info: OS: Linux; CPE: cpe:/o:linux:linux_kernel",
    "osName": "Linux 4.15 - 5.19"
   },
   {
    "ip": "10.20.4.10",
    "name": "kst-jump-01.corp.kestrelmfg.example",
    "lat": "0.0058s",
    "down": "filtered",
    "ports": [
     [
      135,
      "msrpc",
      "Microsoft Windows RPC"
     ],
     [
      139,
      "netbios-ssn",
      "Microsoft Windows netbios-ssn"
     ],
     [
      445,
      "microsoft-ds?",
      ""
     ],
     [
      3389,
      "ms-wbt-server",
      "Microsoft Terminal Services"
     ],
     [
      49664,
      "msrpc",
      "Microsoft Windows RPC"
     ],
     [
      49665,
      "msrpc",
      "Microsoft Windows RPC"
     ],
     [
      49666,
      "msrpc",
      "Microsoft Windows RPC"
     ]
    ],
    "os": [
     "Warning: OSScan results may be unreliable because we could not find at least 1 open and 1 closed port",
     "Device type: general purpose",
     "Running (JUST GUESSING): Microsoft Windows 2022|2019|10 (91%)",
     "OS CPE: cpe:/o:microsoft:windows_server_2022 cpe:/o:microsoft:windows_server_2019 cpe:/o:microsoft:windows_10",
     "Aggressive OS guesses: Microsoft Windows Server 2022 (91%), Microsoft Windows Server 2019 (88%), Microsoft Windows 10 1909 - 21H2 (85%)",
     "No exact OS matches for host (test conditions non-ideal).",
     "Network Distance: 2 hops"
    ],
    "info": "Service Info: OS: Windows; CPE: cpe:/o:microsoft:windows",
    "osName": "Microsoft Windows Server 2022",
    "win": "2022",
    "smb": "Message signing enabled but not required"
   },
   {
    "ip": "10.20.5.40",
    "name": "kst-vscan-01.corp.kestrelmfg.example",
    "lat": "0.000040s",
    "down": "closed",
    "ports": [
     [
      22,
      "ssh",
      "OpenSSH 8.9p1 Ubuntu 3ubuntu0.13 (Ubuntu Linux; protocol 2.0)"
     ],
     [
      9392,
      "ssl/http",
      "Kestrel scanner web console"
     ]
    ],
    "os": [
     "Device type: general purpose",
     "Running: Linux 4.X|5.X",
     "OS CPE: cpe:/o:linux:linux_kernel:4 cpe:/o:linux:linux_kernel:5",
     "OS details: Linux 4.15 - 5.19",
     "Network Distance: 0 hops"
    ],
    "info": "Service Info: OS: Linux; CPE: cpe:/o:linux:linux_kernel",
    "osName": "Linux 4.15 - 5.19",
    "self": true
   },
   {
    "ip": "10.20.6.10",
    "name": "kst-bkp-01.corp.kestrelmfg.example",
    "lat": "0.0075s",
    "down": "filtered",
    "ports": [
     [
      135,
      "msrpc",
      "Microsoft Windows RPC"
     ],
     [
      139,
      "netbios-ssn",
      "Microsoft Windows netbios-ssn"
     ],
     [
      445,
      "microsoft-ds?",
      ""
     ],
     [
      3389,
      "ms-wbt-server",
      "Microsoft Terminal Services"
     ],
     [
      5985,
      "http",
      "Microsoft HTTPAPI httpd 2.0 (SSDP/UPnP)"
     ],
     [
      9401,
      "unknown",
      ""
     ],
     [
      10005,
      "unknown",
      ""
     ],
     [
      49664,
      "msrpc",
      "Microsoft Windows RPC"
     ],
     [
      49665,
      "msrpc",
      "Microsoft Windows RPC"
     ],
     [
      49666,
      "msrpc",
      "Microsoft Windows RPC"
     ]
    ],
    "os": [
     "Warning: OSScan results may be unreliable because we could not find at least 1 open and 1 closed port",
     "Device type: general purpose",
     "Running (JUST GUESSING): Microsoft Windows 2022|2019|10 (91%)",
     "OS CPE: cpe:/o:microsoft:windows_server_2022 cpe:/o:microsoft:windows_server_2019 cpe:/o:microsoft:windows_10",
     "Aggressive OS guesses: Microsoft Windows Server 2022 (91%), Microsoft Windows Server 2019 (88%), Microsoft Windows 10 1909 - 21H2 (85%)",
     "No exact OS matches for host (test conditions non-ideal).",
     "Network Distance: 2 hops"
    ],
    "info": "Service Info: OS: Windows; CPE: cpe:/o:microsoft:windows",
    "osName": "Microsoft Windows Server 2022",
    "win": "2022",
    "smb": "Message signing enabled but not required",
    "titles": {
     "5985": "Not Found"
    }
   },
   {
    "ip": "10.20.6.20",
    "name": "kst-sftp-01.corp.kestrelmfg.example",
    "lat": "0.0092s",
    "down": "closed",
    "ports": [
     [
      22,
      "ssh",
      "OpenSSH 8.2p1 Ubuntu 4ubuntu0.11 (Ubuntu Linux; protocol 2.0)"
     ]
    ],
    "os": [
     "Device type: general purpose",
     "Running: Linux 4.X|5.X",
     "OS CPE: cpe:/o:linux:linux_kernel:4 cpe:/o:linux:linux_kernel:5",
     "OS details: Linux 4.15 - 5.19",
     "Network Distance: 2 hops"
    ],
    "info": "Service Info: OS: Linux; CPE: cpe:/o:linux:linux_kernel",
    "osName": "Linux 4.15 - 5.19"
   },
   {
    "ip": "10.20.7.10",
    "name": "kst-erp-01.corp.kestrelmfg.example",
    "lat": "0.0064s",
    "down": "filtered",
    "ports": [
     [
      135,
      "msrpc",
      "Microsoft Windows RPC"
     ],
     [
      139,
      "netbios-ssn",
      "Microsoft Windows netbios-ssn"
     ],
     [
      445,
      "microsoft-ds?",
      ""
     ],
     [
      3389,
      "ms-wbt-server",
      "Microsoft Terminal Services"
     ],
     [
      5985,
      "http",
      "Microsoft HTTPAPI httpd 2.0 (SSDP/UPnP)"
     ],
     [
      8443,
      "ssl/http",
      "Apache httpd 2.4.49 ((Win64) OpenSSL/1.1.1k)"
     ],
     [
      49664,
      "msrpc",
      "Microsoft Windows RPC"
     ],
     [
      49665,
      "msrpc",
      "Microsoft Windows RPC"
     ],
     [
      49666,
      "msrpc",
      "Microsoft Windows RPC"
     ]
    ],
    "os": [
     "Warning: OSScan results may be unreliable because we could not find at least 1 open and 1 closed port",
     "Device type: general purpose",
     "Running (JUST GUESSING): Microsoft Windows 2019|2016|10 (90%)",
     "OS CPE: cpe:/o:microsoft:windows_server_2019 cpe:/o:microsoft:windows_server_2016 cpe:/o:microsoft:windows_10",
     "Aggressive OS guesses: Microsoft Windows Server 2019 (90%), Microsoft Windows Server 2016 (87%), Microsoft Windows 10 1709 - 1909 (85%)",
     "No exact OS matches for host (test conditions non-ideal).",
     "Network Distance: 2 hops"
    ],
    "info": "Service Info: OS: Windows; CPE: cpe:/o:microsoft:windows",
    "osName": "Microsoft Windows Server 2019",
    "win": "2019",
    "smb": "Message signing enabled but not required",
    "tls": {
     "8443": [
      "TLSv1.0",
      "TLSv1.2"
     ]
    },
    "titles": {
     "5985": "Not Found",
     "8443": "KestrelERP Web Portal"
    }
   },
   {
    "ip": "10.20.7.20",
    "name": "kst-mes-01.corp.kestrelmfg.example",
    "lat": "0.0083s",
    "down": "filtered",
    "ports": [
     [
      135,
      "msrpc",
      "Microsoft Windows RPC"
     ],
     [
      139,
      "netbios-ssn",
      "Microsoft Windows netbios-ssn"
     ],
     [
      443,
      "ssl/http",
      "Microsoft IIS httpd 10.0"
     ],
     [
      445,
      "microsoft-ds?",
      ""
     ],
     [
      3389,
      "ms-wbt-server",
      "Microsoft Terminal Services"
     ],
     [
      5985,
      "http",
      "Microsoft HTTPAPI httpd 2.0 (SSDP/UPnP)"
     ],
     [
      49664,
      "msrpc",
      "Microsoft Windows RPC"
     ],
     [
      49665,
      "msrpc",
      "Microsoft Windows RPC"
     ],
     [
      49666,
      "msrpc",
      "Microsoft Windows RPC"
     ]
    ],
    "os": [
     "Warning: OSScan results may be unreliable because we could not find at least 1 open and 1 closed port",
     "Device type: general purpose",
     "Running (JUST GUESSING): Microsoft Windows 2019|2016|10 (90%)",
     "OS CPE: cpe:/o:microsoft:windows_server_2019 cpe:/o:microsoft:windows_server_2016 cpe:/o:microsoft:windows_10",
     "Aggressive OS guesses: Microsoft Windows Server 2019 (90%), Microsoft Windows Server 2016 (87%), Microsoft Windows 10 1709 - 1909 (85%)",
     "No exact OS matches for host (test conditions non-ideal).",
     "Network Distance: 2 hops"
    ],
    "info": "Service Info: OS: Windows; CPE: cpe:/o:microsoft:windows",
    "osName": "Microsoft Windows Server 2019",
    "win": "2019",
    "smb": "Message signing enabled but not required",
    "titles": {
     "443": "Kestrel MES",
     "5985": "Not Found"
    }
   },
   {
    "ip": "10.20.7.30",
    "name": "kst-hist-01.corp.kestrelmfg.example",
    "lat": "0.0036s",
    "down": "filtered",
    "ports": [
     [
      135,
      "msrpc",
      "Microsoft Windows RPC"
     ],
     [
      139,
      "netbios-ssn",
      "Microsoft Windows netbios-ssn"
     ],
     [
      443,
      "ssl/http",
      "Microsoft IIS httpd 10.0"
     ],
     [
      445,
      "microsoft-ds?",
      ""
     ],
     [
      3389,
      "ms-wbt-server",
      "Microsoft Terminal Services"
     ],
     [
      5985,
      "http",
      "Microsoft HTTPAPI httpd 2.0 (SSDP/UPnP)"
     ],
     [
      49664,
      "msrpc",
      "Microsoft Windows RPC"
     ],
     [
      49665,
      "msrpc",
      "Microsoft Windows RPC"
     ],
     [
      49666,
      "msrpc",
      "Microsoft Windows RPC"
     ]
    ],
    "os": [
     "Warning: OSScan results may be unreliable because we could not find at least 1 open and 1 closed port",
     "Device type: general purpose",
     "Running (JUST GUESSING): Microsoft Windows 2019|2016|10 (90%)",
     "OS CPE: cpe:/o:microsoft:windows_server_2019 cpe:/o:microsoft:windows_server_2016 cpe:/o:microsoft:windows_10",
     "Aggressive OS guesses: Microsoft Windows Server 2019 (90%), Microsoft Windows Server 2016 (87%), Microsoft Windows 10 1709 - 1909 (85%)",
     "No exact OS matches for host (test conditions non-ideal).",
     "Network Distance: 2 hops"
    ],
    "info": "Service Info: OS: Windows; CPE: cpe:/o:microsoft:windows",
    "osName": "Microsoft Windows Server 2019",
    "win": "2019",
    "smb": "Message signing enabled but not required",
    "titles": {
     "443": "Plant Historian",
     "5985": "Not Found"
    }
   },
   {
    "ip": "10.20.7.40",
    "name": "kst-app-01.corp.kestrelmfg.example",
    "lat": "0.0056s",
    "down": "closed",
    "ports": [
     [
      22,
      "ssh",
      "OpenSSH 8.9p1 Ubuntu 3ubuntu0.13 (Ubuntu Linux; protocol 2.0)"
     ],
     [
      443,
      "ssl/http",
      "nginx 1.18.0 (Ubuntu)"
     ]
    ],
    "os": [
     "Device type: general purpose",
     "Running: Linux 4.X|5.X",
     "OS CPE: cpe:/o:linux:linux_kernel:4 cpe:/o:linux:linux_kernel:5",
     "OS details: Linux 4.15 - 5.19",
     "Network Distance: 2 hops"
    ],
    "info": "Service Info: OS: Linux; CPE: cpe:/o:linux:linux_kernel",
    "osName": "Linux 4.15 - 5.19"
   },
   {
    "ip": "10.20.7.77",
    "name": "",
    "lat": "0.0033s",
    "down": "closed",
    "ports": [
     [
      23,
      "telnet",
      "BusyBox telnetd"
     ],
     [
      80,
      "http",
      "lighttpd 1.4.35"
     ],
     [
      502,
      "mbap?",
      ""
     ]
    ],
    "os": [
     "Device type: general purpose|specialized",
     "Running: Linux 3.X|4.X",
     "OS CPE: cpe:/o:linux:linux_kernel:3 cpe:/o:linux:linux_kernel:4",
     "OS details: Linux 3.2 - 4.9",
     "Network Distance: 2 hops"
    ],
    "info": "Service Info: Host: GW-4ETH; Device: specialized",
    "osName": "Linux 3.2 - 4.9",
    "hold": "unregistered device answering Modbus/TCP on 502 and BusyBox telnet; owner unknown"
   },
   {
    "ip": "10.20.8.11",
    "name": "kst-hv-01.corp.kestrelmfg.example",
    "lat": "0.0020s",
    "down": "closed",
    "ports": [
     [
      80,
      "http",
      "VMware ESXi Server httpd"
     ],
     [
      443,
      "ssl/https",
      "VMware ESXi SOAP API 7.0.3"
     ],
     [
      902,
      "ssl/vmware-auth",
      "VMware Authentication Daemon 1.10 (Uses VNC, SOAP)"
     ]
    ],
    "os": [
     "Device type: specialized",
     "Running: VMware ESXi 7.X",
     "OS CPE: cpe:/o:vmware:esxi:7",
     "OS details: VMware ESXi 7.0",
     "Network Distance: 2 hops"
    ],
    "info": "Service Info: Host: kst-hv-01.corp.kestrelmfg.example; OS: VMware ESXi; CPE: cpe:/o:vmware:esxi:7.0.3",
    "osName": "VMware ESXi 7.0",
    "titles": {
     "80": "Did not follow redirect to https://kst-hv-01.corp.kestrelmfg.example/",
     "443": "Site doesn't have a title (text/html; charset=utf-8)."
    },
    "certs": {
     "443": {
      "subject": "commonName=kst-hv-01.corp.kestrelmfg.example/organizationName=VMware, Inc",
      "san": "DNS:kst-hv-01.corp.kestrelmfg.example",
      "issuer": "commonName=CA/domainComponent=vsphere/domainComponent=local/organizationName=VMware",
      "type": "rsa",
      "bits": 2048,
      "alg": "sha256WithRSAEncryption",
      "from": "2026-01-14T18:31:05",
      "to": "2028-01-14T18:31:05"
     }
    }
   },
   {
    "ip": "10.20.8.12",
    "name": "kst-hv-02.corp.kestrelmfg.example",
    "lat": "0.0073s",
    "down": "closed",
    "ports": [
     [
      80,
      "http",
      "VMware ESXi Server httpd"
     ],
     [
      443,
      "ssl/https",
      "VMware ESXi SOAP API 7.0.3"
     ],
     [
      902,
      "ssl/vmware-auth",
      "VMware Authentication Daemon 1.10 (Uses VNC, SOAP)"
     ]
    ],
    "os": [
     "Device type: specialized",
     "Running: VMware ESXi 7.X",
     "OS CPE: cpe:/o:vmware:esxi:7",
     "OS details: VMware ESXi 7.0",
     "Network Distance: 2 hops"
    ],
    "info": "Service Info: Host: kst-hv-02.corp.kestrelmfg.example; OS: VMware ESXi; CPE: cpe:/o:vmware:esxi:7.0.3",
    "osName": "VMware ESXi 7.0",
    "titles": {
     "80": "Did not follow redirect to https://kst-hv-02.corp.kestrelmfg.example/",
     "443": "Site doesn't have a title (text/html; charset=utf-8)."
    },
    "certs": {
     "443": {
      "subject": "commonName=kst-hv-02.corp.kestrelmfg.example/organizationName=VMware, Inc",
      "san": "DNS:kst-hv-02.corp.kestrelmfg.example",
      "issuer": "commonName=CA/domainComponent=vsphere/domainComponent=local/organizationName=VMware",
      "type": "rsa",
      "bits": 2048,
      "alg": "sha256WithRSAEncryption",
      "from": "2026-01-14T18:31:05",
      "to": "2028-01-14T18:31:05"
     }
    }
   },
   {
    "ip": "10.20.8.13",
    "name": "kst-hv-03.corp.kestrelmfg.example",
    "lat": "0.0040s",
    "down": "closed",
    "ports": [
     [
      80,
      "http",
      "VMware ESXi Server httpd"
     ],
     [
      443,
      "ssl/https",
      "VMware ESXi SOAP API 7.0.3"
     ],
     [
      902,
      "ssl/vmware-auth",
      "VMware Authentication Daemon 1.10 (Uses VNC, SOAP)"
     ]
    ],
    "os": [
     "Device type: specialized",
     "Running: VMware ESXi 7.X",
     "OS CPE: cpe:/o:vmware:esxi:7",
     "OS details: VMware ESXi 7.0",
     "Network Distance: 2 hops"
    ],
    "info": "Service Info: Host: kst-hv-03.corp.kestrelmfg.example; OS: VMware ESXi; CPE: cpe:/o:vmware:esxi:7.0.3",
    "osName": "VMware ESXi 7.0",
    "titles": {
     "80": "Did not follow redirect to https://kst-hv-03.corp.kestrelmfg.example/",
     "443": "Site doesn't have a title (text/html; charset=utf-8)."
    },
    "certs": {
     "443": {
      "subject": "commonName=kst-hv-03.corp.kestrelmfg.example/organizationName=VMware, Inc",
      "san": "DNS:kst-hv-03.corp.kestrelmfg.example",
      "issuer": "commonName=CA/domainComponent=vsphere/domainComponent=local/organizationName=VMware",
      "type": "rsa",
      "bits": 2048,
      "alg": "sha256WithRSAEncryption",
      "from": "2026-01-14T18:31:05",
      "to": "2028-01-14T18:31:05"
     }
    }
   },
   {
    "ip": "10.20.9.201",
    "name": "",
    "lat": "0.0069s",
    "down": "closed",
    "ports": [
     [
      22,
      "ssh",
      "OpenSSH 9.6p1 Ubuntu 3ubuntu13.5 (Ubuntu Linux; protocol 2.0)"
     ],
     [
      8080,
      "http",
      "Jetty 10.0.18"
     ]
    ],
    "os": [
     "Device type: general purpose",
     "Running: Linux 4.X|5.X",
     "OS CPE: cpe:/o:linux:linux_kernel:4 cpe:/o:linux:linux_kernel:5",
     "OS details: Linux 4.15 - 5.19",
     "Network Distance: 2 hops"
    ],
    "info": "Service Info: OS: Linux; CPE: cpe:/o:linux:linux_kernel",
    "osName": "Linux 4.15 - 5.19",
    "titles": {
     "8080": "Dashboard [Jenkins]"
    }
   },
   {
    "ip": "172.16.10.5",
    "name": "kst-vpn-01.corp.kestrelmfg.example",
    "lat": "0.0031s",
    "down": "filtered",
    "ports": [
     [
      443,
      "ssl/https",
      ""
     ]
    ],
    "os": [
     "No exact OS matches for host (test conditions non-ideal).",
     "Network Distance: 2 hops"
    ],
    "info": "",
    "osName": ""
   },
   {
    "ip": "172.16.10.10",
    "name": "kst-web-01.corp.kestrelmfg.example",
    "lat": "0.0029s",
    "down": "filtered",
    "ports": [
     [
      22,
      "ssh",
      "OpenSSH 8.9p1 Ubuntu 3ubuntu0.13 (Ubuntu Linux; protocol 2.0)"
     ],
     [
      443,
      "ssl/http",
      "nginx 1.18.0 (Ubuntu)"
     ]
    ],
    "os": [
     "Warning: OSScan results may be unreliable because we could not find at least 1 open and 1 closed port",
     "Device type: general purpose",
     "Running: Linux 4.X|5.X",
     "OS CPE: cpe:/o:linux:linux_kernel:4 cpe:/o:linux:linux_kernel:5",
     "OS details: Linux 4.15 - 5.19",
     "Network Distance: 2 hops"
    ],
    "info": "Service Info: OS: Linux; CPE: cpe:/o:linux:linux_kernel",
    "osName": "Linux 4.15 - 5.19",
    "tls": {
     "443": [
      "TLSv1.0",
      "TLSv1.2",
      "TLSv1.3"
     ]
    },
    "titles": {
     "443": "Kestrel Manufacturing | Industrial Pump Assemblies"
    },
    "certs": {
     "443": {
      "subject": "commonName=www.kestrelmfg.example",
      "san": "DNS:www.kestrelmfg.example, DNS:kestrelmfg.example",
      "issuer": "commonName=Example Public TLS CA R2/organizationName=Example Trust Services/countryName=US",
      "type": "ec",
      "bits": 256,
      "alg": "ecdsa-with-SHA384",
      "from": "2027-01-08T00:00:00",
      "to": "2027-04-08T23:59:59"
     }
    }
   },
   {
    "ip": "203.0.113.10",
    "name": "www.kestrelmfg.example",
    "lat": "0.0011s",
    "down": "filtered",
    "ports": [
     [
      80,
      "http",
      "nginx 1.18.0 (Ubuntu)"
     ],
     [
      443,
      "ssl/http",
      "nginx 1.18.0 (Ubuntu)"
     ]
    ],
    "os": [],
    "info": "Service Info: OS: Linux; CPE: cpe:/o:linux:linux_kernel",
    "osName": "",
    "ext": true,
    "titles": {
     "80": "Did not follow redirect to https://www.kestrelmfg.example/",
     "443": "Kestrel Manufacturing | Industrial Pump Assemblies"
    }
   },
   {
    "ip": "203.0.113.12",
    "name": "vpn.kestrelmfg.example",
    "lat": "0.0012s",
    "down": "filtered",
    "ports": [
     [
      443,
      "ssl/https",
      ""
     ]
    ],
    "os": [],
    "info": "",
    "osName": "",
    "ext": true,
    "titles": {
     "443": "Kestrel Remote Access"
    }
   },
   {
    "ip": "203.0.113.18",
    "name": "",
    "lat": "0.0014s",
    "down": "filtered",
    "ports": [],
    "os": [
     "Warning: OSScan results may be unreliable because we could not find at least 1 open and 1 closed port",
     "Device type: general purpose",
     "Running (JUST GUESSING): Microsoft Windows 2019|2016|10 (90%)",
     "OS CPE: cpe:/o:microsoft:windows_server_2019 cpe:/o:microsoft:windows_server_2016 cpe:/o:microsoft:windows_10",
     "Aggressive OS guesses: Microsoft Windows Server 2019 (90%), Microsoft Windows Server 2016 (87%), Microsoft Windows 10 1709 - 1909 (85%)",
     "No exact OS matches for host (test conditions non-ideal).",
     "Network Distance: 3 hops"
    ],
    "info": "Service Info: OS: Windows; CPE: cpe:/o:microsoft:windows",
    "osName": "Microsoft Windows Server 2019",
    "ext": true,
    "win": "2019",
    "rdpAs": "kst-hist-01.corp.kestrelmfg.example"
   }
  ],
  "scope": {
   "allowed": [
    "10.20.0.0/20",
    "172.16.10.0/24",
    "203.0.113.1-20"
   ],
   "ot": "10.50.0.0/16",
   "roe": "SCAN-ROE-2027-03"
  },
  "top": [
   7,
   9,
   13,
   21,
   22,
   23,
   25,
   26,
   37,
   53,
   79,
   80,
   81,
   88,
   106,
   110,
   111,
   113,
   119,
   135,
   139,
   143,
   144,
   179,
   199,
   389,
   427,
   443,
   444,
   445,
   464,
   465,
   513,
   514,
   515,
   543,
   544,
   548,
   554,
   587,
   593,
   631,
   636,
   646,
   873,
   902,
   990,
   993,
   995,
   1025,
   1026,
   1027,
   1028,
   1029,
   1110,
   1433,
   1720,
   1723,
   1755,
   1900,
   2000,
   2001,
   2049,
   2121,
   2717,
   3000,
   3128,
   3268,
   3269,
   3306,
   3389,
   3986,
   4899,
   5000,
   5009,
   5051,
   5060,
   5101,
   5190,
   5357,
   5432,
   5631,
   5666,
   5800,
   5900,
   5985,
   6000,
   6001,
   6646,
   7070,
   8000,
   8008,
   8009,
   8080,
   8081,
   8089,
   8443,
   8888,
   9100,
   9200,
   9999,
   10000,
   32768,
   49152,
   49153,
   49154,
   49155,
   49156,
   49157
  ],
  "svc": {
   "21": "ftp",
   "22": "ssh",
   "23": "telnet",
   "25": "smtp",
   "53": "domain",
   "80": "http",
   "88": "kerberos-sec",
   "135": "msrpc",
   "139": "netbios-ssn",
   "389": "ldap",
   "443": "https",
   "445": "microsoft-ds",
   "464": "kpasswd5",
   "502": "mbap",
   "587": "submission",
   "593": "http-rpc-epmap",
   "636": "ldapssl",
   "902": "iss-realsecure",
   "1433": "ms-sql-s",
   "3268": "globalcatLDAP",
   "3269": "globalcatLDAPssl",
   "3389": "ms-wbt-server",
   "5601": "esmagent",
   "5985": "wsman",
   "8000": "http-alt",
   "8080": "http-proxy",
   "8443": "https-alt",
   "9200": "wap-wsp",
   "9389": "adws",
   "27000": "flexlm0"
  },
  "build": {
   "2016": "10.0.14393",
   "2019": "10.0.17763",
   "2022": "10.0.20348"
  },
  "tlsWeb": {
   "TLSv1.0": [
    "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA (secp256r1) - A",
    "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA (secp256r1) - A",
    "TLS_RSA_WITH_3DES_EDE_CBC_SHA (rsa 2048) - C"
   ],
   "TLSv1.2": [
    "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 (secp256r1) - A",
    "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 (secp256r1) - A",
    "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 (secp256r1) - A"
   ],
   "TLSv1.3": [
    "TLS_AKE_WITH_AES_256_GCM_SHA384 (ecdh_x25519) - A",
    "TLS_AKE_WITH_CHACHA20_POLY1305_SHA256 (ecdh_x25519) - A",
    "TLS_AKE_WITH_AES_128_GCM_SHA256 (ecdh_x25519) - A"
   ]
  }
 },
 "fs": {
  "/etc/hostname": "kst-vscan-01\n",
  "/etc/os-release": "PRETTY_NAME=\"Ubuntu 22.04.5 LTS\"\nNAME=\"Ubuntu\"\nVERSION_ID=\"22.04\"\nVERSION=\"22.04.5 LTS (Jammy Jellyfish)\"\nID=ubuntu\nID_LIKE=debian\n",
  "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nsyslog:x:104:111::/home/syslog:/usr/sbin/nologin\n_gvm:x:120:127::/var/lib/gvm:/usr/sbin/nologin\nsvc_scan:x:1100:1100:Vulnerability scan service account,,,:/home/svc_scan:/usr/sbin/nologin\nanalyst:x:1000:1000:SOC analyst,,,:/home/analyst:/bin/bash\njsmith:x:1001:1001:Jordan Smith,,,:/home/jsmith:/bin/bash\n",
  "/etc/group": "root:x:0:\nadm:x:4:syslog,analyst\nsudo:x:27:jsmith\nsyslog:x:111:\n_gvm:x:127:\nsvc_scan:x:1100:\nanalyst:x:1000:\njsmith:x:1001:\n",
  "/etc/hosts": "127.0.0.1 localhost\n10.20.5.40 kst-vscan-01.corp.kestrelmfg.example kst-vscan-01\n",
  "/home/analyst/": {
   "owner": "analyst",
   "group": "analyst",
   "mode": "750"
  },
  "/home/svc_scan/": {
   "owner": "svc_scan",
   "group": "svc_scan",
   "mode": "700"
  },
  "/usr/local/bin/kst-scan-guard": {
   "size": 18312,
   "binary": true,
   "fileType": "ELF 64-bit LSB pie executable, x86-64, dynamically linked, stripped",
   "strings": [
    "kst-scan-guard",
    "SCAN-ROE-2027-03",
    "10.50.0.0/16"
   ]
  },
  "/home/analyst/README.txt": {
   "owner": "analyst",
   "group": "analyst",
   "content": "Monday 2027-03-22: discovery of the server zone from KST-VSCAN-01\n\nFiles\n  scans/kst-servers-2027-03-22.nmap    full discovery scan (normal output), run at 19:00 CDT\n  scans/kst-servers-2027-03-22.gnmap   the same scan in greppable format\n  cmdb/cmdb-servers.csv                CMDB extract for the server zone\n  roe/SCAN-ROE-2027-03.txt             draft rules of engagement\n\nWork through these\n  1. Read the first and last lines of the .nmap file: command, options, exclusion, hosts up.\n  2. Run your own ping sweep of the server zone with sudo nmap -sn, excluding the scanner.\n     Save the greppable output (-oG FILE) so you can work with it.\n  3. Reconcile: which live IPs are not in the CMDB, and which CMDB servers did not answer?\n     grep -v -f, cut, sort and awk are enough (see the hints in the Commands panel).\n  4. For each unknown host, look at its services (the saved scan, or a targeted scan of\n     that host only). Do not probe anything that might be an OT device.\n  5. A CMDB server that blocks ping: re-scan it on its own ports with -Pn.\n  6. Count RDP exposure across the zone and find the ERP server's web port.\n  7. Try something the scan guard should stop (the OT network, or the vuln script category)\n     and read why.\n"
  },
  "/home/analyst/scans/": {
   "owner": "analyst",
   "group": "analyst",
   "mode": "755"
  },
  "/home/analyst/scans/kst-servers-2027-03-22.nmap": {
   "owner": "_gvm",
   "group": "analyst",
   "mode": "644",
   "mtime": "2027-03-23 02:47:31",
   "blob": "w11-nmap--nmap"
  },
  "/home/analyst/scans/kst-servers-2027-03-22.gnmap": {
   "owner": "_gvm",
   "group": "analyst",
   "mode": "644",
   "mtime": "2027-03-23 02:47:31",
   "blob": "w11-nmap--gnmap"
  },
  "/home/analyst/cmdb/cmdb-servers.csv": {
   "owner": "analyst",
   "group": "analyst",
   "mode": "644",
   "mtime": "2027-03-22 15:10:00",
   "content": "asset,ip,os,role,criticality,notes\nKST-DC-01,10.20.1.10,Windows Server 2022,Domain controller,Critical,\nKST-DC-02,10.20.1.11,Windows Server 2022,Domain controller,Critical,\nKST-CA-01,10.20.1.20,Windows Server 2022,Internal certificate authority,Critical,\nKST-FS-01,10.20.2.20,Windows Server 2019,File server,High,\nKST-SQL-01,10.20.2.30,Windows Server 2022,SQL Server 2019 (ERP and MES databases),Critical,\nKST-EXCH-HYB-01,10.20.2.40,Windows Server 2019,Exchange hybrid,High,\nKST-PRINT-01,10.20.2.50,Windows Server 2016,Print server,Low,Decommission change CHG-3110 completed 2027-02-26; CMDB record not yet retired\nKST-WSUS-01,10.20.2.60,Windows Server 2019,Windows Server Update Services,Medium,\nKST-LIC-01,10.20.2.70,Windows Server 2019,CAD license server,Medium,Host firewall allows inbound only from Engineering 10.10.30.0/24 on 27000-27010/tcp; ICMP blocked\nKST-SPLUNK-01,10.20.3.15,Red Hat Enterprise Linux 9,SIEM,High,\nKST-ELASTIC-01,10.20.3.16,Ubuntu 22.04 LTS,Elastic Security,High,\nKST-NSM-01,10.20.3.20,Ubuntu 22.04 LTS,Zeek and Suricata sensor,High,Monitoring interface has no IP\nKST-JUMP-01,10.20.4.10,Windows Server 2022,Admin jump host,High,\nKST-VSCAN-01,10.20.5.40,Ubuntu 22.04 LTS,Vulnerability scanner,High,Scan source\nKST-BKP-01,10.20.6.10,Windows Server 2022,Backup server,Critical,Backup jobs 22:00-02:00 CDT\nKST-SFTP-01,10.20.6.20,Ubuntu 20.04 LTS,Supplier file exchange,Medium,\nKST-ERP-01,10.20.7.10,Windows Server 2019,ERP application server (vendor-bundled web tier),Critical,\nKST-MES-01,10.20.7.20,Windows Server 2019,Manufacturing execution system,Critical,Talks to plant HMIs through KST-OT-JMP-01\nKST-HIST-01,10.20.7.30,Windows Server 2019,Plant data historian,High,\nKST-APP-01,10.20.7.40,Ubuntu 22.04 LTS,Intranet applications,Medium,\nKST-HV-01,10.20.8.11,VMware ESXi 7.0,Hypervisor,Critical,\nKST-HV-02,10.20.8.12,VMware ESXi 7.0,Hypervisor,Critical,\nKST-HV-03,10.20.8.13,VMware ESXi 7.0,Hypervisor,Critical,\n"
  },
  "/home/analyst/roe/SCAN-ROE-2027-03.txt": {
   "owner": "analyst",
   "group": "analyst",
   "mode": "644",
   "mtime": "2027-03-22 16:02:00",
   "content": "SCAN-ROE-2027-03  Rules of engagement: server zone scanning (DRAFT)\nStatus: draft for review by the SOC. Final version must be signed by the CISO (Priya Natarajan).\n\nScan source      KST-VSCAN-01 10.20.5.40 (this host). nmap here runs through\n                 /usr/local/bin/kst-scan-guard, which refuses targets outside scope.\nScope            Server VLANs 10.20.0.0/20\n                 DMZ 172.16.10.0/24\n                 Kestrel public addresses 203.0.113.1-20 (external exposure checks)\nAlways excluded  10.20.5.40   the scanner itself\n                 10.50.0.0/16 OT network (passive monitoring only; never actively scanned)\nHold list        Any device found during discovery that is not in the CMDB and looks\n                 like an embedded or OT device: discovery only until the owner is found.\n                 TODO: add the hold-list entries from Monday's discovery.\nWindow           TODO (see CMDB notes for jobs that must not be disturbed)\nIntensity        -T3 or gentler on production. No intrusive NSE categories (vuln, exploit,\n                 dos, brute, intrusive). One named script at a time for validation.\nStop procedure   TODO\nNotification     SOC lead Marcus Chen is told before each scan so IDS alerts from\n                 10.20.5.40 inside the window can be closed against this document.\n"
  }
 },
 "writable": [
  "/home/analyst",
  "/tmp"
 ],
 "programs": {
  "nmap": {
   "summary": "Network scanner (Nmap 7.95), run through Kestrel's scan guard",
   "usage": "nmap [-sn | -sS | -sT] [-sV] [-O] [-p LIST | -p-] [-Pn] [--script NAME] [--exclude LIST] [-oA BASE] TARGETS",
   "path": "/usr/bin/nmap",
   "fn": function nmapFn(args, ctx) {
  var D = ctx.data, NET = D.net, SC = D.scope, VERSION = '7.95';
  function ip2n(s) { var p = String(s).split('.'); if (p.length !== 4) return null; var n = 0; for (var i = 0; i < 4; i++) { if (!/^\d{1,3}$/.test(p[i]) || +p[i] > 255) return null; n = n * 256 + (+p[i]); } return n; }
  function n2ip(n) { return [Math.floor(n / 16777216) % 256, Math.floor(n / 65536) % 256, Math.floor(n / 256) % 256, n % 256].join('.'); }
  function byName(s) { s = String(s).toLowerCase(); for (var i = 0; i < NET.length; i++) { var h = NET[i]; if (h.name && (h.name === s || h.name.split('.')[0] === s)) return h; } return null; }
  function range(spec) {
    var m = /^(\d+\.\d+\.\d+\.\d+)\/(\d{1,2})$/.exec(spec);
    if (m) { var b = ip2n(m[1]), bits = +m[2]; if (b == null || bits > 32 || bits < 8) return null; var size = Math.pow(2, 32 - bits), lo = Math.floor(b / size) * size; return { lo: lo, hi: lo + size - 1 }; }
    m = /^(\d+\.\d+\.\d+)\.(\d{1,3})-(\d{1,3})$/.exec(spec);
    if (m) { var a = ip2n(m[1] + '.' + m[2]), z = ip2n(m[1] + '.' + m[3]); if (a == null || z == null || z < a) return null; return { lo: a, hi: z }; }
    var one = ip2n(spec);
    if (one != null) return { lo: one, hi: one };
    var h = byName(spec);
    if (h) { var x = ip2n(h.ip); return { lo: x, hi: x, named: true }; }
    return null;
  }
  function inR(n, rs) { for (var i = 0; i < rs.length; i++) if (n >= rs[i].lo && n <= rs[i].hi) return true; return false; }
  function guard(msg) { return { err: 'kst-scan-guard: ' + msg, code: 1 }; }
  var HELP = ['Nmap ' + VERSION + ' ( https://nmap.org )', 'Usage: nmap [Scan Type(s)] [Options] {target specification}', 'Options available in this lab:', '  -sn            host discovery only (ping sweep)', '  -sS / -sT      TCP SYN scan (needs root) / TCP connect scan', '  -sV            probe open ports for service and version', '  -O             OS detection (needs root)', '  -A             -sV -O -sC', '  -sC / --script NAME[,NAME]   NSE: http-title, ssl-cert, ssl-enum-ciphers, smb2-security-mode, rdp-ntlm-info (or default, safe, discovery)', '  -p LIST | -p-  ports (22,80,443 or 1-1024 or all 65535 with -p-)', '  -Pn            skip host discovery: treat every target as up', '  -n             no reverse DNS', '  --open         show only open ports', '  --reason       show why each port has its state', '  -T0..-T5       timing template', '  --exclude LIST / --excludefile FILE / -iL FILE', '  -oN / -oG / -oX / -oA BASE   save output (-oG - prints greppable output)', 'Targets: 10.20.7.10, 10.20.0.0/20, 10.20.7.1-50, kst-erp-01'];
  if (!args.length || args[0] === '-h' || args[0] === '--help') return { out: HELP };
  if (args[0] === '-V' || args[0] === '--version') return { out: ['Nmap version ' + VERSION + ' ( https://nmap.org )', 'Platform: x86_64-pc-linux-gnu'] };
  var o = { scan: null, sV: false, sn: false, Pn: false, O: false, sC: false, n: false, open: false, reason: false, ports: null, scripts: [], excl: [], out: {}, targets: [], T: 3 };
  var i, a, cmdline = 'nmap ' + args.join(' ');
  function need(k) { if (i + 1 >= args.length) return false; i++; return true; }
  for (i = 0; i < args.length; i++) {
    a = args[i];
    if (a === '-sS' || a === '-sT') o.scan = a.slice(1);
    else if (a === '-sV') o.sV = true;
    else if (a === '-sn' || a === '-sP') o.sn = true;
    else if (a === '-Pn' || a === '-P0') o.Pn = true;
    else if (a === '-O') o.O = true;
    else if (a === '-A') { o.sV = true; o.O = true; o.sC = true; }
    else if (a === '-sC') o.sC = true;
    else if (a === '-sVC' || a === '-sCV') { o.sV = true; o.sC = true; }
    else if (a === '-n' || a === '-R') o.n = a === '-n';
    else if (/^-v+$/.test(a) || /^-d+$/.test(a) || a === '--traceroute' || a === '--system-dns') { }
    else if (a === '--open') o.open = true;
    else if (a === '--reason') o.reason = true;
    else if (/^-T[0-5]$/.test(a)) o.T = +a.charAt(2);
    else if (a === '-p-') o.ports = '-';
    else if (a === '-p') { if (!need()) return { err: 'nmap: option requires an argument -- \'p\'', code: 255 }; o.ports = args[i]; }
    else if (/^-p./.test(a)) o.ports = a.slice(2);
    else if (a === '--script' || a === '-script') { if (!need()) return { err: 'nmap: option \'--script\' requires an argument', code: 255 }; o.scripts = o.scripts.concat(args[i].split(',')); }
    else if (/^--script=/.test(a)) o.scripts = o.scripts.concat(a.slice(9).split(','));
    else if (a === '--script-args') need();
    else if (/^--script-args=/.test(a)) { }
    else if (a === '--exclude') { if (!need()) return { err: 'nmap: option \'--exclude\' requires an argument', code: 255 }; o.excl = o.excl.concat(args[i].split(',')); }
    else if (a === '--excludefile' || a === '-iL') {
      if (!need()) return { err: 'nmap: option \'' + a + '\' requires an argument', code: 255 };
      var txt = ctx.read(args[i]);
      if (txt == null) return { err: 'Failed to open input file ' + args[i] + ' for reading\nQUITTING!', code: 1 };
      var items = txt.split(/[\s,]+/).filter(function (x) { return x && x.charAt(0) !== '#'; });
      if (a === '-iL') o.targets = o.targets.concat(items); else o.excl = o.excl.concat(items);
    }
    else if (/^-o[NGXA]$/.test(a)) { if (!need()) return { err: 'nmap: option requires an argument -- \'' + a.charAt(2) + '\'', code: 255 }; o.out[a.charAt(2)] = args[i]; }
    else if (a === '-sU' || a === '-sA' || a === '-sF' || a === '-sX' || a === '-sN' || a === '-sW' || a === '-sY' || a === '-sO') return { err: 'kst lab: only TCP SYN (-sS) and connect (-sT) scans are simulated on KST-VSCAN-01. UDP and stealth scan types are not part of this lab.', code: 1 };
    else if (a === '-F' || a === '--top-ports' || a === '-6' || a === '-f' || a === '-D' || a === '-S' || a === '--data-length') return { err: 'kst lab: ' + a + ' is not simulated here. Use -p with a port list, -p- for every port, or no -p for the default top 1,000 ports.', code: 1 };
    else if (a.charAt(0) === '-') return { err: 'nmap: unrecognized option \'' + a + '\'\nSee the output of nmap -h for a summary of options.\nQUITTING!', code: 255 };
    else o.targets.push(a);
  }
  var root = ctx.isRoot;
  if (o.scan === 'sS' && !root) return { err: 'You requested a scan type which requires root privileges.\nQUITTING!', code: 1 };
  if (o.O && !root) return { err: 'TCP/IP fingerprinting (for OS scan) requires root privileges.\nQUITTING!', code: 1 };
  if (!o.scan) o.scan = root ? 'sS' : 'sT';

  var portList = null;
  if (!o.sn) {
    if (o.ports === '-') { portList = 'all'; }
    else if (o.ports) {
      portList = [];
      var parts = String(o.ports).split(',');
      for (var pi = 0; pi < parts.length; pi++) {
        var ps = parts[pi].replace(/^T:/, '');
        if (/^U:/.test(ps)) return { err: 'kst lab: UDP ports are not simulated in this lab.', code: 1 };
        var mm = /^(\d*)-(\d*)$/.exec(ps);
        if (mm) { var lo = mm[1] ? +mm[1] : 1, hi = mm[2] ? +mm[2] : 65535; if (lo < 1 || hi > 65535 || hi < lo) return { err: 'Your port specifications are illegal.  Example of proper form: "-100,200-1024,T:3000-4000,U:60000-"\nQUITTING!', code: 1 }; portList.push([lo, hi]); }
        else if (/^\d+$/.test(ps) && +ps >= 1 && +ps <= 65535) portList.push([+ps, +ps]);
        else return { err: 'Error #487: Your port specifications are illegal.  Example of proper form: "-100,200-1024,T:3000-4000,U:60000-"\nQUITTING!', code: 1 };
      }
    } else portList = 'top';
  }
  function scanned(p) { if (portList === 'all') return true; if (portList === 'top') return D.top.indexOf(p) >= 0; for (var k = 0; k < portList.length; k++) if (p >= portList[k][0] && p <= portList[k][1]) return true; return false; }
  function scannedCount() { if (portList === 'all') return 65535; if (portList === 'top') return 1000; var c = 0, seen = {}; for (var k = 0; k < portList.length; k++) for (var p = portList[k][0]; p <= portList[k][1]; p++) if (!seen[p]) { seen[p] = 1; c++; } return c; }

  var SCRIPTS = ['http-title', 'ssl-cert', 'ssl-enum-ciphers', 'smb2-security-mode', 'rdp-ntlm-info'];
  var BAD = /^(vuln|exploit|intrusive|dos|brute|fuzzer|malware|all|auth|external)$/;
  var want = {};
  if (o.sC) { want['http-title'] = want['ssl-cert'] = want['smb2-security-mode'] = want['rdp-ntlm-info'] = true; }
  for (i = 0; i < o.scripts.length; i++) {
    var s = o.scripts[i].replace(/\.nse$/, '').trim();
    if (!s) continue;
    if (BAD.test(s) || /^(smb-vuln|http-vuln|ssl-heartbleed|http-shellshock|ms-sql-brute|ssh-brute|http-slowloris)/.test(s)) return guard('script category or script \'' + s + '\' includes intrusive checks and is not approved under ' + SC.roe + '. Run the one script you need, for example --script smb2-security-mode or --script ssl-enum-ciphers.');
    if (s === 'default' || s === 'safe') { want['http-title'] = want['ssl-cert'] = want['smb2-security-mode'] = want['rdp-ntlm-info'] = true; continue; }
    if (s === 'discovery') { for (var q = 0; q < SCRIPTS.length; q++) want[SCRIPTS[q]] = true; continue; }
    if (SCRIPTS.indexOf(s) >= 0) { want[s] = true; continue; }
    if (/^(modbus-discover|s7-info|enip-info|bacnet-info)$/.test(s)) return guard('\'' + s + '\' probes industrial control devices. OT assessment is passive only under ' + SC.roe + '.');
    if (/^[a-z0-9-]+$/.test(s)) return { err: 'kst lab: the script \'' + s + '\' is not installed in this lab. Available: ' + SCRIPTS.join(', ') + ' (or the categories default, safe, discovery).', code: 1 };
    return { err: 'NSE: failed to initialize the script engine:\n/usr/share/nmap/nse_main.lua:829: \'' + s + '\' did not match a category, filename, or directory\nQUITTING!', code: 1 };
  }
  var anyScript = Object.keys(want).length > 0 && !o.sn;

  if (!o.targets.length) return { out: ['Starting Nmap ' + VERSION + ' ( https://nmap.org ) at ' + ctx.fmtTime(ctx.now(), '%Y-%m-%d %H:%M') + ' ' + (ctx.sc.tzName || 'UTC'), 'WARNING: No targets were specified, so 0 hosts scanned.', 'Nmap done: 0 IP addresses (0 hosts up) scanned in 0.04 seconds'] };
  var tr = [], ex = [], warn = [];
  for (i = 0; i < o.targets.length; i++) {
    var r = range(o.targets[i]);
    if (!r) { if (/^[\d.\/-]+$/.test(o.targets[i])) return { err: 'Error parsing target "' + o.targets[i] + '"\nQUITTING!', code: 1 }; warn.push('Failed to resolve "' + o.targets[i] + '".'); continue; }
    tr.push(r);
  }
  for (i = 0; i < o.excl.length; i++) { var er = range(o.excl[i]); if (er) ex.push(er); }
  if (!tr.length) return { out: ['Starting Nmap ' + VERSION + ' ( https://nmap.org ) at ' + ctx.fmtTime(ctx.now(), '%Y-%m-%d %H:%M') + ' ' + (ctx.sc.tzName || 'UTC')].concat(warn, ['WARNING: No targets were specified, so 0 hosts scanned.', 'Nmap done: 0 IP addresses (0 hosts up) scanned in 0.04 seconds']) };

  var allowed = SC.allowed.map(range), ot = range(SC.ot);
  var total = 0, inside = [];
  for (i = 0; i < tr.length; i++) {
    var R = tr[i];
    if (R.hi - R.lo > 70000) return guard('targets larger than a /16 are not allowed from the scanner.');
    for (var n = R.lo; n <= R.hi; n++) {
      if (inR(n, ex)) continue;
      total++;
      if (n >= ot.lo && n <= ot.hi) return guard('the target includes ' + n2ip(n) + ' in the OT network ' + SC.ot + '. The OT network is out of scope under ' + SC.roe + ' (passive monitoring only). Remove it or add --exclude ' + SC.ot + '.');
      if (!inR(n, allowed)) return guard(n2ip(n) + ' is outside the approved scope in ' + SC.roe + ' (' + SC.allowed.join(', ') + ').');
      inside.push(n);
    }
  }
  if (o.Pn && inside.length > 256) return guard('-Pn on ' + inside.length + ' addresses is not allowed in the scan window: every address would be treated as up and port-scanned. Use -Pn only on specific hosts.');
  var map = {};
  for (i = 0; i < NET.length; i++) map[ip2n(NET[i].ip)] = NET[i];
  var deep = o.sV || o.O || anyScript;
  for (i = 0; i < inside.length; i++) {
    var hh = map[inside[i]];
    if (hh && hh.hold && deep && !o.sn) return guard(hh.ip + ' is on the scan hold list (' + hh.hold + '). Service, OS and script probes are blocked until it is identified. Add --exclude ' + hh.ip + '.');
    if (hh && hh.self) warn.push('kst-scan-guard: warning: the target includes ' + hh.ip + ' (KST-VSCAN-01, this scanner). ' + SC.roe + ' excludes it: add --exclude ' + hh.ip + '.');
  }

  function isUp(h) {
    if (o.Pn) return true;
    if (!h || h.noping) return false;
    if (root || h.self) return true;
    for (var k = 0; k < h.ports.length; k++) if (h.ports[k][0] === 80 || h.ports[k][0] === 443) return true;
    return h.down === 'closed';
  }
  var hosts = [];
  for (i = 0; i < inside.length; i++) {
    var hx = map[inside[i]];
    if (isUp(hx)) hosts.push(hx || { ip: n2ip(inside[i]), name: '', lat: '', down: 'filtered', ports: [], os: [], info: '', ghost: true });
  }
  var TF = [300, 30, 3, 1, 0.6, 0.4][o.T];
  var secs = 0.9 + total * (o.sn ? 0.0079 : 0.0081);
  var nScan = o.sn ? 0 : scannedCount();
  for (i = 0; i < hosts.length; i++) if (!o.sn) secs += nScan * 0.00042 * TF * (hosts[i].down === 'filtered' ? 2.4 : 1) + (o.sV ? 6.4 + hosts[i].ports.length * 0.6 : 0) + (o.O ? 2.1 : 0) + (anyScript ? 1.3 : 0);
  secs = Math.round(secs * 100) / 100;

  function pad(s, w) { s = String(s); while (s.length < w) s += ' '; return s; }
  function rname(h) { return !o.n && h.name ? h.name + ' (' + h.ip + ')' : h.ip; }
  function svcName(h, p) { if (o.sV) return p[1]; var m = D.svc[p[0]]; return m || 'unknown'; }
  function isSsl(p) { return /^ssl\/|^https/.test(p[1]) || p[0] === 443 || p[0] === 8443; }
  function isHttp(p) { return /http/.test(p[1]) || p[0] === 80 || p[0] === 443 || p[0] === 8080 || p[0] === 8443; }
  function certLines(h, p) {
    var c = (h.certs || {})[p[0]];
    if (!c) { var cn = h.name || h.ip; c = { subject: 'commonName=' + cn, san: h.name ? 'DNS:' + cn : '', issuer: 'commonName=Kestrel Issuing CA 01/domainComponent=corp/domainComponent=kestrelmfg/domainComponent=example', type: 'rsa', bits: 2048, alg: 'sha256WithRSAEncryption', from: '2026-05-04T15:20:11', to: '2028-05-03T15:20:11' }; }
    var L = ['ssl-cert: Subject: ' + c.subject];
    if (c.san) L.push('Subject Alternative Name: ' + c.san);
    L.push('Issuer: ' + c.issuer, 'Public Key type: ' + c.type, 'Public Key bits: ' + c.bits, 'Signature Algorithm: ' + c.alg, 'Not valid before: ' + c.from, 'Not valid after:  ' + c.to);
    return L;
  }
  function tlsLines(h, p) {
    var vers = (h.tls || {})[String(p[0])] || ['TLSv1.2', 'TLSv1.3'];
    var L = ['ssl-enum-ciphers: '], least = 'A';
    for (var k = 0; k < vers.length; k++) {
      var cs = D.tlsWeb[vers[k]] || [];
      if (h.ip !== '172.16.10.10' && vers[k] === 'TLSv1.0') cs = cs.filter(function (c) { return !/3DES/.test(c); });
      L.push('  ' + vers[k] + ': ', '    ciphers: ');
      for (var c = 0; c < cs.length; c++) { L.push('      ' + cs[c]); if (/ - C$/.test(cs[c])) least = 'C'; }
      if (vers[k] !== 'TLSv1.3') L.push('    compressors: ', '      NULL');
      L.push('    cipher preference: server');
      if (vers[k] === 'TLSv1.0' && cs.some(function (x) { return /3DES/.test(x); })) L.push('    warnings: ', '      64-bit block cipher 3DES vulnerable to SWEET32 attack');
    }
    L.push('least strength: ' + least);
    return L;
  }
  function rdpLines(h) {
    var fq = h.rdpAs || h.name || '', short = fq.split('.')[0].toUpperCase();
    var w = h.win || '2019';
    return ['rdp-ntlm-info: ', '  Target_Name: KESTREL', '  NetBIOS_Domain_Name: KESTREL', '  NetBIOS_Computer_Name: ' + short, '  DNS_Domain_Name: corp.kestrelmfg.example', '  DNS_Computer_Name: ' + fq, '  DNS_Tree_Name: corp.kestrelmfg.example', '  Product_Version: ' + D.build[w], '  System_Time: ' + new Date(ctx.now()).toISOString().slice(0, 19) + '+00:00'];
  }
  function block(lines) { if (!lines.length) return []; if (lines.length === 1) return ['|_' + lines[0]]; var out = []; for (var k = 0; k < lines.length; k++) out.push((k === lines.length - 1 ? '|_' : '| ') + lines[k]); return out; }
  function portScripts(h, p) {
    var out = [];
    if (want['http-title'] && isHttp(p) && p[0] !== 3389) out = out.concat(block(['http-title: ' + ((h.titles || {})[p[0]] || 'Site doesn\'t have a title (text/html).')]));
    if (want['ssl-cert'] && isSsl(p)) out = out.concat(block(certLines(h, p)));
    if (want['ssl-enum-ciphers'] && isSsl(p)) out = out.concat(block(tlsLines(h, p)));
    if (want['rdp-ntlm-info'] && p[0] === 3389) out = out.concat(block(rdpLines(h)));
    return out;
  }

  var normal = [], grep = [], xml = [], up = 0;
  var startTxt = ctx.fmtTime(ctx.now(), '%Y-%m-%d %H:%M') + ' ' + (ctx.sc.tzName || 'UTC');
  normal.push('Starting Nmap ' + VERSION + ' ( https://nmap.org ) at ' + startTxt);
  for (i = 0; i < warn.length; i++) normal.push(warn[i]);
  for (var hi2 = 0; hi2 < hosts.length; hi2++) {
    var h = hosts[hi2];
    up++;
    var gname = 'Host: ' + h.ip + ' (' + (o.n ? '' : h.name) + ')';
    if (o.sn) {
      normal.push('Nmap scan report for ' + rname(h));
      normal.push(h.ghost || (o.Pn && h.noping) ? 'Host is up.' : 'Host is up (' + h.lat + ' latency).');
      grep.push(gname + '\tStatus: Up');
      xml.push('<host><status state="up"/><address addr="' + h.ip + '" addrtype="ipv4"/>' + (h.name && !o.n ? '<hostnames><hostname name="' + h.name + '" type="PTR"/></hostnames>' : '') + '</host>');
      continue;
    }
    var openP = h.ports.filter(function (p) { return scanned(p[0]); });
    if (o.open && !openP.length) { up--; continue; }
    var nonOpen = nScan - openP.length;
    normal.push('Nmap scan report for ' + rname(h));
    normal.push(h.ghost || h.noping ? 'Host is up.' : 'Host is up (' + h.lat + ' latency).');
    var state = h.down, why = state === 'filtered' ? 'no-response' : 'reset';
    var listed = [];
    if (nonOpen > 0 && (nonOpen > 25 || o.open)) {
      if (!openP.length) normal.push('All ' + nScan + ' scanned ports on ' + rname(h) + ' are in ignored states.');
      normal.push('Not shown: ' + nonOpen + ' ' + state + ' tcp ports (' + why + ')');
    } else if (nonOpen > 0) {
      var have = {}; for (var k = 0; k < openP.length; k++) have[openP[k][0]] = 1;
      for (k = 0; k < portList.length; k++) for (var pp = portList[k][0]; pp <= portList[k][1]; pp++) if (!have[pp]) { have[pp] = 1; listed.push([pp, null, '']); }
    }
    var rows = openP.map(function (p) { return { p: p, st: 'open', why: 'syn-ack' }; }).concat(listed.map(function (p) { return { p: p, st: state, why: why === 'reset' ? 'reset' : 'no-response' }; }));
    rows.sort(function (x, y) { return x.p[0] - y.p[0]; });
    var gports = [];
    if (rows.length) {
      var cells = rows.map(function (r) { return [r.p[0] + '/tcp', r.st, r.st === 'open' ? svcName(h, r.p) : (D.svc[r.p[0]] || 'unknown'), r.why + (r.st === 'open' ? ' ttl 126' : ''), r.st === 'open' ? r.p[2] : '']; });
      var head = ['PORT', 'STATE', 'SERVICE', 'REASON', 'VERSION'];
      var cols = [0, 1, 2]; if (o.reason) cols.push(3); if (o.sV) cols.push(4);
      var w = cols.map(function (c) { var m2 = head[c].length; cells.forEach(function (r) { if (c !== cols[cols.length - 1] && r[c].length > m2) m2 = r[c].length; }); return m2 + 1; });
      var fmt = function (r) { var s2 = ''; cols.forEach(function (c, j) { s2 += j === cols.length - 1 ? r[c] : pad(r[c], w[j]); }); return s2.replace(/\s+$/, ''); };
      normal.push(fmt(head));
      rows.forEach(function (r, j) {
        normal.push(fmt(cells[j]));
        if (r.st === 'open') normal = normal.concat(portScripts(h, r.p));
        gports.push(r.p[0] + '/' + r.st + '/tcp//' + (r.st === 'open' ? svcName(h, r.p) : (D.svc[r.p[0]] || 'unknown')).replace(/\//g, '|') + '//' + (o.sV && r.st === 'open' ? r.p[2].replace(/\//g, '|') : '') + '/');
      });
    }
    if (o.O) {
      if (h.os && h.os.length) normal = normal.concat(h.os);
      else if (!openP.length) normal.push('Too many fingerprints match this host to give specific OS details', 'Network Distance: 2 hops');
      else normal.push('No exact OS matches for host (test conditions non-ideal).', 'Network Distance: ' + (h.ext ? 3 : 2) + ' hops');
    }
    if (o.sV && h.info && openP.length) normal.push(h.info);
    var hs = [];
    if (want['smb2-security-mode'] && openP.some(function (p) { return p[0] === 445; }) && h.smb) hs = hs.concat(block(['smb2-security-mode: ', '  3:1:1: ', '    ' + h.smb]));
    if (hs.length) { normal.push(''); normal.push('Host script results:'); normal = normal.concat(hs); }
    normal.push('');
    grep.push(gname + '\tStatus: Up');
    grep.push(gname + '\tPorts: ' + gports.join(', ') + (nonOpen > 25 || (o.open && nonOpen) ? '\tIgnored State: ' + state + ' (' + nonOpen + ')' : '') + (o.O && h.osName ? '\tOS: ' + h.osName : ''));
    xml.push('<host><status state="up"/><address addr="' + h.ip + '" addrtype="ipv4"/>' + (h.name && !o.n ? '<hostnames><hostname name="' + h.name + '" type="PTR"/></hostnames>' : '') + '<ports>' + openP.map(function (p) { return '<port protocol="tcp" portid="' + p[0] + '"><state state="open" reason="syn-ack"/><service name="' + svcName(h, p).replace(/"/g, '') + '"' + (o.sV && p[2] ? ' product="' + p[2].replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;') + '"' : '') + '/></port>'; }).join('') + '</ports></host>');
  }
  if (total === 1 && !up && !o.open) normal.push('Note: Host seems down. If it is really up, but blocking our ping probes, try -Pn');
  if (!o.sn && (o.sV || o.O)) normal.push((o.O && o.sV ? 'OS and Service detection performed.' : o.O ? 'OS detection performed.' : 'Service detection performed.') + ' Please report any incorrect results at https://nmap.org/submit/ .');
  var summary = total + ' IP address' + (total === 1 ? '' : 'es') + ' (' + up + ' host' + (up === 1 ? '' : 's') + ' up) scanned in ' + secs.toFixed(2) + ' seconds';
  normal.push('Nmap done: ' + summary);
  var startMs = ctx.now(), endMs = startMs + Math.round(secs * 1000);
  var lng = function (ms) { return ctx.fmtTime(ms, '%a %b %d %H:%M:%S %Y'); };
  var files = {};
  var bodyN = normal.slice(1).filter(function (l) { return !/^Nmap done: /.test(l); });
  files.N = ['# Nmap ' + VERSION + ' scan initiated ' + lng(startMs) + ' as: ' + cmdline].concat(bodyN, ['# Nmap done at ' + lng(endMs) + ' -- ' + summary]).join('\n') + '\n';
  files.G = ['# Nmap ' + VERSION + ' scan initiated ' + lng(startMs) + ' as: ' + cmdline].concat(grep, ['# Nmap done at ' + lng(endMs) + ' -- ' + summary]).join('\n') + '\n';
  files.X = '<?xml version="1.0" encoding="UTF-8"?>\n<nmaprun scanner="nmap" args="' + cmdline.replace(/"/g, '&quot;') + '" version="' + VERSION + '">\n' + xml.join('\n') + '\n<runstats><finished elapsed="' + secs.toFixed(2) + '" summary="' + summary + '"/><hosts up="' + up + '" down="' + (total - up) + '" total="' + total + '"/></runstats>\n</nmaprun>\n';
  var targetsOut = [];
  if (o.out.A) { targetsOut.push(['N', o.out.A + '.nmap'], ['G', o.out.A + '.gnmap'], ['X', o.out.A + '.xml']); }
  ['N', 'G', 'X'].forEach(function (k) { if (o.out[k]) targetsOut.push([k, o.out[k]]); });
  var stdoutGrep = false, stdoutLines = normal;
  for (i = 0; i < targetsOut.length; i++) {
    var t = targetsOut[i];
    if (t[1] === '-') { if (t[0] === 'G') stdoutGrep = true; else if (t[0] === 'X') stdoutLines = files.X.replace(/\n$/, '').split('\n'); continue; }
    if (!ctx.isWritable(t[1])) return { err: 'Failed to open ' + (t[0] === 'N' ? 'normal' : t[0] === 'G' ? 'machine' : 'XML') + ' output file ' + t[1] + ' for writing\nQUITTING!', code: 1 };
    ctx.write(t[1], files[t[0]]);
  }
  if (stdoutGrep) stdoutLines = files.G.replace(/\n$/, '').split('\n');
  return { out: stdoutLines.join('\n'), delay: Math.min(3500, 250 + Math.round(secs * 12)) };
}
  },
  "curl": {
   "summary": "curl is blocked on the scanner",
   "hide": true,
   "cases": [
    {
     "any": true,
     "err": "curl: outbound connections from KST-VSCAN-01 are limited to scan traffic. Use nmap or the scanner console.",
     "code": 1
    }
   ]
  },
  "wget": {
   "summary": "wget is blocked on the scanner",
   "hide": true,
   "cases": [
    {
     "any": true,
     "err": "wget: outbound connections from KST-VSCAN-01 are limited to scan traffic. Use nmap or the scanner console.",
     "code": 1
    }
   ]
  },
  "nc": {
   "summary": "nc is blocked on the scanner",
   "hide": true,
   "cases": [
    {
     "any": true,
     "err": "nc: outbound connections from KST-VSCAN-01 are limited to scan traffic. Use nmap or the scanner console.",
     "code": 1
    }
   ]
  }
 }
});
