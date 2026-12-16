SOC_TOOLS.registerData('terminal', 'w11-pkgcheck', {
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
 "title": "KST-VSCAN-01: validate disputed findings",
 "now": "2027-03-24 03:05:00",
 "cwd": "/home/analyst/validation",
 "brief": "<p>Tuesday night, after the authenticated scan. System owners disputed six findings (<code>disputes.txt</code>). Check each one on the host over SSH (<code>dpkg -l</code>, <code>rpm -q</code>, <code>nginx -V</code>, <code>httpd.exe -v</code>) or from the network with one named NSE script, compare versions with <code>dpkg --compare-versions</code>, and decide true or false positive. Distribution and vendor advisories are in <code>advisories/</code>.</p>",
 "motd": [
  "Welcome to Ubuntu 22.04.5 LTS (GNU/Linux 5.15.0-131-generic x86_64)",
  "",
  " KST-VSCAN-01  Vulnerability scanner  (Kestrel SOC)",
  " Read-only validation access: your key can run commands on the Linux servers and KST-ERP-01.",
  "",
  "Last login: Tue Mar 23 21:40:55 2027 from 10.10.40.21"
 ],
 "hints": [
  {
   "cmd": "cat disputes.txt",
   "note": "The six disputed findings"
  },
  {
   "cmd": "ls advisories",
   "note": "Distribution and vendor advisories"
  },
  {
   "cmd": "ssh kst-web-01 dpkg -l openssh-server",
   "note": "Installed package on a Ubuntu host"
  },
  {
   "cmd": "dpkg --compare-versions 1:8.9p1-3ubuntu0.13 ge 1:8.9p1-3ubuntu0.10 && echo patched || echo vulnerable",
   "note": "Compare Debian versions properly"
  },
  {
   "cmd": "ssh kst-splunk-01 rpm -q openssh-server",
   "note": "Installed package on a Red Hat host"
  },
  {
   "cmd": "ssh kst-web-01 nginx -V 2>&1 | grep -o http_v3_module",
   "note": "Is a module compiled in?"
  },
  {
   "cmd": "sudo nmap -p 445 --script smb2-security-mode 10.20.2.20",
   "note": "SMB signing from the network"
  },
  {
   "cmd": "sudo nmap -sV -p 443 --script ssl-enum-ciphers 172.16.10.10",
   "note": "TLS versions and ciphers"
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
  },
  "hosts": {
   "kst-web-01": {
    "ip": "172.16.10.10",
    "rel": "jammy",
    "os": "Ubuntu 22.04.5 LTS",
    "kernel": "5.15.0-118-generic",
    "pkgs": {
     "openssh-server": "1:8.9p1-3ubuntu0.13",
     "openssh-client": "1:8.9p1-3ubuntu0.13",
     "nginx": "1.18.0-6ubuntu14.6",
     "nginx-core": "1.18.0-6ubuntu14.6",
     "nginx-common": "1.18.0-6ubuntu14.6",
     "bash": "5.1-6ubuntu1.1",
     "lsb-release": "11.1.0ubuntu4",
     "vim": "2:8.2.3995-1ubuntu2.17",
     "curl": "7.81.0-1ubuntu1.16",
     "less": "590-1ubuntu0.22.04.2",
     "git": "1:2.34.1-1ubuntu1.11",
     "python3.10": "3.10.12-1~22.04.5",
     "libexpat1": "2.4.7-1ubuntu0.3",
     "linux-image-5.15.0-118-generic": "5.15.0-118.128",
     "sudo": "1.9.9-1ubuntu2.4",
     "libssl3": "3.0.2-0ubuntu1.18",
     "libxml2": "2.9.13+dfsg-1ubuntu0.5"
    },
    "nginx": true
   },
   "kst-elastic-01": {
    "ip": "10.20.3.16",
    "rel": "jammy",
    "os": "Ubuntu 22.04.5 LTS",
    "kernel": "5.15.0-118-generic",
    "pkgs": {
     "openssh-server": "1:8.9p1-3ubuntu0.13",
     "openssh-client": "1:8.9p1-3ubuntu0.13",
     "bash": "5.1-6ubuntu1.1",
     "elasticsearch": "8.12.2",
     "kibana": "8.12.2",
     "lsb-release": "11.1.0ubuntu4",
     "libxml2": "2.9.13+dfsg-1ubuntu0.4",
     "libc6": "2.35-0ubuntu3.6",
     "curl": "7.81.0-1ubuntu1.16",
     "python3.10": "3.10.12-1~22.04.5",
     "libexpat1": "2.4.7-1ubuntu0.3",
     "sudo": "1.9.9-1ubuntu2.4",
     "libssl3": "3.0.2-0ubuntu1.15",
     "git": "1:2.34.1-1ubuntu1.11",
     "vim": "2:8.2.3995-1ubuntu2.17",
     "openssl": "3.0.2-0ubuntu1.15",
     "linux-image-5.15.0-118-generic": "5.15.0-118.128",
     "linux-image-generic": "5.15.0.130.128",
     "less": "590-1ubuntu0.22.04.2"
    }
   },
   "kst-nsm-01": {
    "ip": "10.20.3.20",
    "rel": "jammy",
    "os": "Ubuntu 22.04.5 LTS",
    "kernel": "5.15.0-127-generic",
    "pkgs": {
     "openssh-server": "1:8.9p1-3ubuntu0.13",
     "openssh-client": "1:8.9p1-3ubuntu0.13",
     "bash": "5.1-6ubuntu1.1",
     "zeek": "6.0.4-0",
     "suricata": "1:7.0.6-0ubuntu2",
     "lsb-release": "11.1.0ubuntu4",
     "libpam0g": "1.4.0-11ubuntu2.4",
     "vim": "2:8.2.3995-1ubuntu2.20",
     "sudo": "1.9.9-1ubuntu2.4",
     "linux-image-generic": "5.15.0.130.128",
     "libssl3": "3.0.2-0ubuntu1.18",
     "curl": "7.81.0-1ubuntu1.19"
    }
   },
   "kst-app-01": {
    "ip": "10.20.7.40",
    "rel": "jammy",
    "os": "Ubuntu 22.04.5 LTS",
    "kernel": "5.15.0-122-generic",
    "pkgs": {
     "openssh-server": "1:8.9p1-3ubuntu0.13",
     "openssh-client": "1:8.9p1-3ubuntu0.13",
     "nginx": "1.18.0-6ubuntu14.6",
     "nginx-core": "1.18.0-6ubuntu14.6",
     "nginx-common": "1.18.0-6ubuntu14.6",
     "bash": "5.1-6ubuntu1.1",
     "lsb-release": "11.1.0ubuntu4",
     "libxml2": "2.9.13+dfsg-1ubuntu0.5",
     "git": "1:2.34.1-1ubuntu1.11",
     "vim": "2:8.2.3995-1ubuntu2.20",
     "python3.10": "3.10.12-1~22.04.6",
     "curl": "7.81.0-1ubuntu1.19",
     "libpam0g": "1.4.0-11ubuntu2.4",
     "libssl3": "3.0.2-0ubuntu1.18"
    },
    "nginx": true,
    "noSvcScan": true
   },
   "kst-sftp-01": {
    "ip": "10.20.6.20",
    "rel": "focal",
    "os": "Ubuntu 20.04.6 LTS",
    "kernel": "5.4.0-204-generic",
    "pkgs": {
     "openssh-server": "1:8.2p1-4ubuntu0.11",
     "openssh-client": "1:8.2p1-4ubuntu0.11",
     "lsb-release": "11.1.0ubuntu2",
     "libxml2": "2.9.10+dfsg-5ubuntu0.20.04.7",
     "libc6": "2.31-0ubuntu9.14",
     "libssl1.1": "1.1.1f-1ubuntu2.22",
     "python3.8": "3.8.10-0ubuntu1~20.04.10",
     "linux-image-5.4.0-190-generic": "5.4.0-190.210",
     "bash": "5.0-6ubuntu1.2",
     "curl": "7.68.0-1ubuntu2.21",
     "linux-image-generic": "5.4.0.204.210",
     "sudo": "1.8.31-1ubuntu1.4"
    }
   },
   "kst-splunk-01": {
    "ip": "10.20.3.15",
    "rpm": true,
    "os": "Red Hat Enterprise Linux release 9.4 (Plow)",
    "kernel": "5.14.0-427.42.el9_4.x86_64",
    "pkgs": {
     "openssh-server": "8.7p1-38.el9_4.4",
     "openssh-clients": "8.7p1-38.el9_4.4",
     "openssh": "8.7p1-38.el9_4.4",
     "bash": "5.1.8-9.el9",
     "sudo": "1.9.5p2-10.el9_4.1",
     "openssl-libs": "3.0.7-27.el9_4.2",
     "curl": "7.76.1-29.el9_4.1",
     "kernel": "5.14.0-427.42",
     "python3": "3.9.18-3.el9_4.5",
     "libxml2": "2.9.13-6.el9_4.1"
    }
   },
   "kst-erp-01": {
    "ip": "10.20.7.10",
    "win": true,
    "pkgs": {}
   }
  },
  "desc": {
   "openssh-server": "secure shell (SSH) server, for secure access from remote machines",
   "openssh-client": "secure shell (SSH) client, for secure access to remote machines",
   "nginx": "small, powerful, scalable web/proxy server",
   "nginx-core": "nginx web/proxy server (standard version)",
   "nginx-common": "small, powerful, scalable web/proxy server - common files",
   "bash": "GNU Bourne Again SHell",
   "sudo": "Provide limited super user privileges to specific users",
   "libssl3": "Secure Sockets Layer toolkit - shared libraries",
   "libssl1.1": "Secure Sockets Layer toolkit - shared libraries",
   "openssl": "Secure Sockets Layer toolkit - cryptographic utility",
   "curl": "command line tool for transferring data with URL syntax",
   "vim": "Vi IMproved - enhanced vi editor",
   "less": "pager program similar to more",
   "libc6": "GNU C Library: Shared libraries",
   "libxml2": "GNOME XML library",
   "git": "fast, scalable, distributed revision control system",
   "libexpat1": "XML parsing C library - runtime library",
   "python3.10": "Interactive high-level object-oriented language (version 3.10)",
   "python3.8": "Interactive high-level object-oriented language (version 3.8)",
   "libpam0g": "Pluggable Authentication Modules library",
   "linux-image-generic": "Generic Linux kernel image",
   "lsb-release": "Linux Standard Base version reporting utility",
   "kibana": "Explore and visualize your Elasticsearch data",
   "elasticsearch": "Distributed RESTful search engine built for the cloud",
   "zeek": "Zeek network security monitor",
   "suricata": "Next Generation Intrusion Detection and Prevention Tool"
  },
  "nginxV": "nginx version: nginx/1.18.0 (Ubuntu)\nbuilt with OpenSSL 3.0.2 15 Mar 2022\nTLS SNI support enabled\nconfigure arguments: --with-cc-opt='-g -O2 -ffile-prefix-map=/build/nginx-k7Lx3P/nginx-1.18.0=. -flto=auto -ffat-lto-objects -fstack-protector-strong -Wformat -Werror=format-security -fPIC -Wdate-time -D_FORTIFY_SOURCE=2' --with-ld-opt='-Wl,-Bsymbolic-functions -flto=auto -Wl,-z,relro -Wl,-z,now -fPIC' --prefix=/usr/share/nginx --conf-path=/etc/nginx/nginx.conf --http-log-path=/var/log/nginx/access.log --error-log-path=/var/log/nginx/error.log --lock-path=/var/lock/nginx.lock --pid-path=/run/nginx.pid --modules-path=/usr/lib/nginx/modules --with-compat --with-debug --with-pcre-jit --with-http_ssl_module --with-http_stub_status_module --with-http_realip_module --with-http_auth_request_module --with-http_v2_module --with-http_dav_module --with-http_slice_module --with-threads --add-dynamic-module=/build/nginx-k7Lx3P/nginx-1.18.0/debian/modules/http-geoip2 --with-http_addition_module --with-http_gunzip_module --with-http_gzip_static_module --with-http_sub_module",
  "rpmChangelog": "* Thu Jan 21 2027 Red Hat Security <security@redhat.example> - 8.7p1-38.4\n- Backport fix for KCVE-2026-29114 from upstream 9.6p1\n\n* Tue Nov 10 2026 Red Hat Security <security@redhat.example> - 8.7p1-38.3\n- Backport fix for KCVE-2026-26603 from upstream 9.0p1\n\n* Wed Sep 02 2026 Red Hat Security <security@redhat.example> - 8.7p1-38.2\n- Backport fix for KCVE-2026-35512 from upstream 9.1p1\n\n* Mon Jul 13 2026 Red Hat Security <security@redhat.example> - 8.7p1-38.1\n- Backport fix for KCVE-2026-27702 from upstream 9.3p2\n- Backport fix for KCVE-2026-31877 from upstream 9.8p1\n\n(Identifiers starting with K are fictional course identifiers.)"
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
  "/home/analyst/validation/disputes.txt": {
   "owner": "analyst",
   "group": "analyst",
   "content": "Disputed findings from Tuesday's scans (2027-03-23), to validate from KST-VSCAN-01\n\n1  KST-WEB-01 172.16.10.10  22/tcp   OpenSSH Signal Handler Race Condition RCE (KCVE-2026-31877)\n   CVSS 8.1, QoD 80%, unauthenticated scan, banner SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.13\n   Owner: \"We patch weekly.\"\n2  KST-FS-01 10.20.2.20     445/tcp  Microsoft Windows SMB: Signing Not Required, CVSS 5.3, QoD 95%\n   Owner: \"Signing is on, we checked the GPO.\"\n3  KST-ERP-01 10.20.7.10    8443/tcp Apache HTTP Server 2.4.49 - 2.4.50 Path Traversal and RCE\n   (CVE-2021-41773, CVE-2021-42013), CVSS 9.8\n   Owner: \"That Apache is part of the ERP vendor's package, Windows Update keeps it patched.\"\n4  KST-WEB-01 172.16.10.10  443/tcp  SSL/TLS: Deprecated TLSv1.0 and TLSv1.1 Protocol Detection, CVSS 4.3\n   Owner: \"Our site uses TLS 1.3.\"\n5  KST-WEB-01 172.16.10.10  443/tcp  nginx HTTP/3 QUIC Module Memory Corruption (KCVE-2026-44120)\n   CVSS 7.5, QoD 80%, banner nginx/1.18.0 (Ubuntu)\n   Owner: \"We don't even run HTTP/3.\"\n6  KST-SPLUNK-01 10.20.3.15 22/tcp   OpenSSH < 9.6p1 Prefix Truncation Weakness (KCVE-2026-29114)\n   CVSS 5.9, banner SSH-2.0-OpenSSH_8.7 (Red Hat Enterprise Linux 9), from the February quarterly scan\n   Owner: \"Red Hat backports fixes.\"\n\nYour admin key works over SSH to the Linux servers and to KST-ERP-01 (Windows OpenSSH).\nRun one command per ssh call, for example:  ssh kst-web-01 dpkg -l openssh-server\nNetwork checks run from here with nmap (one named NSE script at a time).\n",
   "mtime": "2027-03-24 02:50:00"
  },
  "/home/analyst/.ssh/id_ed25519": {
   "owner": "analyst",
   "group": "analyst",
   "mode": "600",
   "content": "-----BEGIN OPENSSH PRIVATE KEY-----\n(lab placeholder)\n-----END OPENSSH PRIVATE KEY-----\n"
  },
  "/home/analyst/.ssh/config": {
   "owner": "analyst",
   "group": "analyst",
   "mode": "600",
   "content": "Host kst-*\n    User analyst\n    IdentityFile ~/.ssh/id_ed25519\n"
  },
  "/home/analyst/validation/advisories/ubuntu-KCVE-2026-21950.txt": {
   "owner": "analyst",
   "group": "analyst",
   "content": "Ubuntu CVE tracker (Kestrel internal mirror)\n\nIdentifier:  KCVE-2026-21950   (fictional course identifier)\nReported as: nginx < 1.21.0 Resolver Off-by-One Heap Write\nPackage:     nginx\nUpstream:    see notes\n\nRelease              Status\nnoble  (24.04 LTS)   Released (1:9.6p1-3ubuntu13.4)\njammy  (22.04 LTS)   Released (1.18.0-6ubuntu14.4)\n\nCompare the installed package version (dpkg -l) with the fixed version for the\nhost's release, using dpkg --compare-versions, not by eye.\n",
   "mtime": "2027-03-24 02:48:00"
  },
  "/home/analyst/validation/advisories/ubuntu-KCVE-2026-24418.txt": {
   "owner": "analyst",
   "group": "analyst",
   "content": "Ubuntu CVE tracker (Kestrel internal mirror)\n\nIdentifier:  KCVE-2026-24418   (fictional course identifier)\nReported as: nginx < 1.25.3 HTTP/2 Rapid Reset Denial of Service\nPackage:     nginx\nUpstream:    see notes\n\nRelease              Status\nnoble  (24.04 LTS)   Released (1:9.6p1-3ubuntu13.4)\njammy  (22.04 LTS)   Released (1.18.0-6ubuntu14.6)\n\nCompare the installed package version (dpkg -l) with the fixed version for the\nhost's release, using dpkg --compare-versions, not by eye.\n",
   "mtime": "2027-03-24 02:48:00"
  },
  "/home/analyst/validation/advisories/ubuntu-KCVE-2026-26603.txt": {
   "owner": "analyst",
   "group": "analyst",
   "content": "Ubuntu CVE tracker (Kestrel internal mirror)\n\nIdentifier:  KCVE-2026-26603   (fictional course identifier)\nReported as: OpenSSH < 9.0 scp Client Path Handling\nPackage:     openssh\nUpstream:    fixed in 9.0p1\n\nRelease              Status\nnoble  (24.04 LTS)   Released (1:9.6p1-3ubuntu13.4)\njammy  (22.04 LTS)   Released (1:8.9p1-3ubuntu0.11)\nfocal  (20.04 LTS)   Released (1:8.2p1-4ubuntu0.11)\n\nCompare the installed package version (dpkg -l) with the fixed version for the\nhost's release, using dpkg --compare-versions, not by eye.\n",
   "mtime": "2027-03-24 02:48:00"
  },
  "/home/analyst/validation/advisories/ubuntu-KCVE-2026-27702.txt": {
   "owner": "analyst",
   "group": "analyst",
   "content": "Ubuntu CVE tracker (Kestrel internal mirror)\n\nIdentifier:  KCVE-2026-27702   (fictional course identifier)\nReported as: OpenSSH < 9.3p2 ssh-agent Remote Code Execution\nPackage:     openssh\nUpstream:    fixed in 9.3p2\n\nRelease              Status\nnoble  (24.04 LTS)   Released (1:9.6p1-3ubuntu13.4)\njammy  (22.04 LTS)   Released (1:8.9p1-3ubuntu0.6)\nfocal  (20.04 LTS)   Released (1:8.2p1-4ubuntu0.4)\n\nCompare the installed package version (dpkg -l) with the fixed version for the\nhost's release, using dpkg --compare-versions, not by eye.\n",
   "mtime": "2027-03-24 02:48:00"
  },
  "/home/analyst/validation/advisories/ubuntu-KCVE-2026-29114.txt": {
   "owner": "analyst",
   "group": "analyst",
   "content": "Ubuntu CVE tracker (Kestrel internal mirror)\n\nIdentifier:  KCVE-2026-29114   (fictional course identifier)\nReported as: OpenSSH < 9.6p1 Prefix Truncation Weakness\nPackage:     openssh\nUpstream:    fixed in 9.6p1\n\nRelease              Status\nnoble  (24.04 LTS)   Released (1:9.6p1-3ubuntu13.4)\njammy  (22.04 LTS)   Released (1:8.9p1-3ubuntu0.13)\nfocal  (20.04 LTS)   Released (1:8.2p1-4ubuntu0.9)\n\nCompare the installed package version (dpkg -l) with the fixed version for the\nhost's release, using dpkg --compare-versions, not by eye.\n",
   "mtime": "2027-03-24 02:48:00"
  },
  "/home/analyst/validation/advisories/ubuntu-KCVE-2026-31877.txt": {
   "owner": "analyst",
   "group": "analyst",
   "content": "Ubuntu CVE tracker (Kestrel internal mirror)\n\nIdentifier:  KCVE-2026-31877   (fictional course identifier)\nReported as: OpenSSH < 9.8p1 Signal Handler Race Condition RCE\nPackage:     openssh\nUpstream:    fixed in 9.8p1\n\nRelease              Status\nnoble  (24.04 LTS)   Released (1:9.6p1-3ubuntu13.4)\njammy  (22.04 LTS)   Released (1:8.9p1-3ubuntu0.10)\nfocal  (20.04 LTS)   Released (1:8.2p1-4ubuntu0.12)\n\nCompare the installed package version (dpkg -l) with the fixed version for the\nhost's release, using dpkg --compare-versions, not by eye.\n",
   "mtime": "2027-03-24 02:48:00"
  },
  "/home/analyst/validation/advisories/ubuntu-KCVE-2026-35512.txt": {
   "owner": "analyst",
   "group": "analyst",
   "content": "Ubuntu CVE tracker (Kestrel internal mirror)\n\nIdentifier:  KCVE-2026-35512   (fictional course identifier)\nReported as: OpenSSH < 9.1p1 Double Free in Pre-Auth\nPackage:     openssh\nUpstream:    fixed in 9.1p1\n\nRelease              Status\nnoble  (24.04 LTS)   Released (1:9.6p1-3ubuntu13.4)\njammy  (22.04 LTS)   Released (1:8.9p1-3ubuntu0.8)\nfocal  (20.04 LTS)   Released (1:8.2p1-4ubuntu0.10)\n\nCompare the installed package version (dpkg -l) with the fixed version for the\nhost's release, using dpkg --compare-versions, not by eye.\n",
   "mtime": "2027-03-24 02:48:00"
  },
  "/home/analyst/validation/advisories/ubuntu-KCVE-2026-41950.txt": {
   "owner": "analyst",
   "group": "analyst",
   "content": "Ubuntu CVE tracker (Kestrel internal mirror)\n\nIdentifier:  KCVE-2026-41950   (fictional course identifier)\nReported as: OpenSSH < 9.9p2 Authentication Bypass in Keyboard-Interactive\nPackage:     openssh\nUpstream:    fixed in 9.9p2\n\nRelease              Status\nnoble  (24.04 LTS)   Released (1:9.6p1-3ubuntu13.4)\njammy  (22.04 LTS)   Needed (no fix released yet)\nfocal  (20.04 LTS)   Needed (no fix released yet)\n\nCompare the installed package version (dpkg -l) with the fixed version for the\nhost's release, using dpkg --compare-versions, not by eye.\n",
   "mtime": "2027-03-24 02:48:00"
  },
  "/home/analyst/validation/advisories/ubuntu-KCVE-2026-44120.txt": {
   "owner": "analyst",
   "group": "analyst",
   "content": "Ubuntu CVE tracker (Kestrel internal mirror)\n\nIdentifier:  KCVE-2026-44120   (fictional course identifier)\nReported as: nginx HTTP/3 QUIC Module Memory Corruption\nPackage:     nginx\nUpstream:    fixed in 1.27.4\n\nRelease              Status\nnoble  (24.04 LTS)   Not affected (code not present)\njammy  (22.04 LTS)   Not affected (code not present)\nfocal  (20.04 LTS)   Not affected (code not present)\n\nCompare the installed package version (dpkg -l) with the fixed version for the\nhost's release, using dpkg --compare-versions, not by eye.\nUpstream note: the HTTP/3 module was introduced in nginx 1.25.0.\n",
   "mtime": "2027-03-24 02:48:00"
  },
  "/home/analyst/validation/advisories/ubuntu-KCVE-2026-44187.txt": {
   "owner": "analyst",
   "group": "analyst",
   "content": "Ubuntu CVE tracker (Kestrel internal mirror)\n\nIdentifier:  KCVE-2026-44187   (fictional course identifier)\nReported as: nginx < 1.27.4 HTTP/3 QUIC Use-After-Free\nPackage:     nginx\nUpstream:    see notes\n\nRelease              Status\nnoble  (24.04 LTS)   Not affected (code not present)\njammy  (22.04 LTS)   Not affected (code not present)\nfocal  (20.04 LTS)   Not affected (code not present)\n\nCompare the installed package version (dpkg -l) with the fixed version for the\nhost's release, using dpkg --compare-versions, not by eye.\n",
   "mtime": "2027-03-24 02:48:00"
  },
  "/home/analyst/validation/advisories/redhat-openssh-advisories.txt": {
   "owner": "analyst",
   "group": "analyst",
   "content": "Red Hat security data (Kestrel internal mirror), openssh, Red Hat Enterprise Linux 9\n\nIdentifier          Upstream fix   RHEL 9 fixed package\nKCVE-2026-29114     9.6p1          openssh-8.7p1-38.el9_4.4\nKCVE-2026-26603     9.0p1          openssh-8.7p1-38.el9_4.3\nKCVE-2026-35512     9.1p1          openssh-8.7p1-38.el9_4.2\nKCVE-2026-31877     9.8p1          openssh-8.7p1-38.el9_4.1\nKCVE-2026-41950     9.9p2          no fix released yet\nKCVE-2026-27702     9.3p2          openssh-8.7p1-38.el9_4.1\n\nRed Hat keeps the upstream version (8.7p1) and backports fixes into new releases.\nCompare the release part (after the hyphen) of rpm -q openssh-server with the\nfixed package. Identifiers starting with K are fictional course identifiers.\n",
   "mtime": "2027-03-24 02:48:00"
  },
  "/home/analyst/validation/advisories/kerp-2027-004.txt": {
   "owner": "analyst",
   "group": "analyst",
   "content": "KestrelERP vendor bulletin KERP-2027-004 (2027-03-08)\n\nAffected:   KestrelERP web tier 11.0 - 11.3, which bundle Apache HTTP Server 2.4.49\n            (C:\\Program Files\\KestrelERP\\web\\bin\\httpd.exe)\nIssues:     CVE-2021-41773 and CVE-2021-42013 (path traversal and remote code execution)\n            in the bundled Apache. Windows Update does not service the bundled Apache.\nFix:        upgrade to web tier 11.4, which bundles Apache HTTP Server 2.4.62.\n",
   "mtime": "2027-03-24 02:48:00"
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
  "ssh": {
   "summary": "Run one command on a server over SSH (read-only validation access)",
   "usage": "ssh HOST COMMAND   (HOST: kst-web-01, kst-elastic-01, kst-nsm-01, kst-app-01, kst-sftp-01, kst-splunk-01, kst-erp-01)",
   "fn": function sshFn(args, ctx) {
  var D = ctx.data, H = D.hosts;
  var user = null, i = 0, hostArg = null;
  for (; i < args.length; i++) {
    var a = args[i];
    if (a === '-i' || a === '-p' || a === '-o' || a === '-F' || a === '-J') { i++; continue; }
    if (a === '-l') { user = args[++i]; continue; }
    if (/^-[46AaCfgKkMNnqsTtVvXxYy]+$/.test(a)) continue;
    if (a.charAt(0) === '-') return { err: 'ssh: unknown option -- ' + a.replace(/^-+/, ''), code: 255 };
    hostArg = a; i++; break;
  }
  if (!hostArg) return { err: 'usage: ssh [-46AaCfGgKkMNnqsTtVvXxYy] [-i identity_file] [-l login_name] [-p port] destination [command]', code: 255 };
  var at = hostArg.indexOf('@');
  if (at >= 0) { user = hostArg.slice(0, at); hostArg = hostArg.slice(at + 1); }
  user = user || ctx.user.name || 'analyst';
  var key = hostArg.toLowerCase().replace(/\.corp\.kestrelmfg\.example$/, ''), h = H[key];
  if (!h) { for (var k in H) if (H[k].ip === hostArg) { key = k; h = H[k]; } }
  if (!h) return { err: 'ssh: Could not resolve hostname ' + hostArg + ': Name or service not known', code: 255 };
  if (user === 'svc_scan' && h.noSvcScan) return { err: 'svc_scan@' + key + ': Permission denied (publickey).', code: 255 };
  if (user === 'root') return { err: 'root@' + key + ': Permission denied (publickey).', code: 255 };
  var remote = args.slice(i).join(' ').trim();
  if (!remote) return { err: 'kst lab: interactive SSH sessions are not simulated. Run one command per call, for example:\n  ssh ' + key + (h.win ? ' "C:\\Program Files\\KestrelERP\\web\\bin\\httpd.exe" -v' : ' dpkg -l openssh-server'), code: 1 };
  var segs = remote.split('|');
  var r = runRemote(h, key, segs[0].trim());
  for (var s = 1; s < segs.length; s++) r = filter(r, segs[s].trim());
  return r;

  function vercmp(a, b) {
    function order(c) { if (!c || /\d/.test(c)) return 0; if (/[A-Za-z]/.test(c)) return c.charCodeAt(0); if (c === '~') return -1; return c.charCodeAt(0) + 256; }
    function part(x, y) {
      var i1 = 0, j1 = 0;
      while (i1 < x.length || j1 < y.length) {
        var fd = 0;
        while ((i1 < x.length && !/\d/.test(x.charAt(i1))) || (j1 < y.length && !/\d/.test(y.charAt(j1)))) { var ac = order(x.charAt(i1)), bc = order(y.charAt(j1)); if (ac !== bc) return ac - bc; i1++; j1++; }
        while (x.charAt(i1) === '0') i1++;
        while (y.charAt(j1) === '0') j1++;
        while (/\d/.test(x.charAt(i1)) && /\d/.test(y.charAt(j1))) { if (!fd) fd = x.charCodeAt(i1) - y.charCodeAt(j1); i1++; j1++; }
        if (/\d/.test(x.charAt(i1))) return 1;
        if (/\d/.test(y.charAt(j1))) return -1;
        if (fd) return fd;
      }
      return 0;
    }
    function split(v) { var e = 0, m = /^(\d+):(.*)$/.exec(v); if (m) { e = +m[1]; v = m[2]; } var d = v.lastIndexOf('-'); return { e: e, u: d >= 0 ? v.slice(0, d) : v, r: d >= 0 ? v.slice(d + 1) : '' }; }
    var A = split(a), B = split(b);
    if (A.e !== B.e) return A.e - B.e;
    return part(A.u, B.u) || part(A.r, B.r);
  }
  function words(c) { var out = [], m, re = /"([^"]*)"|'([^']*)'|(\S+)/g; while ((m = re.exec(c))) out.push(m[1] != null ? m[1] : m[2] != null ? m[2] : m[3]); return out; }
  function filter(r, cmd) {
    if (r.code && !r.out) return r;
    var w = words(cmd), lines = (r.out || '').replace(/\n$/, '').split('\n');
    if (w[0] === 'grep') {
      var fl = '', pat = null;
      for (var q = 1; q < w.length; q++) { if (w[q].charAt(0) === '-' && pat == null) fl += w[q].slice(1); else if (pat == null) pat = w[q]; }
      if (pat == null) return { err: 'kst lab: inside a quoted remote command only simple grep, head, tail and wc -l are simulated. Pipe on your side instead: ssh HOST CMD | grep ...', code: 2 };
      var re2 = new RegExp(/F/.test(fl) ? pat.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') : pat, /i/.test(fl) ? 'i' : '');
      var hit = lines.filter(function (l) { return re2.test(l) !== /v/.test(fl); });
      if (/c/.test(fl)) return { out: String(hit.length), code: hit.length ? 0 : 1 };
      if (/o/.test(fl)) { var g = new RegExp(re2.source, re2.flags + 'g'), o2 = []; hit.forEach(function (l) { var mm = l.match(g); if (mm) o2 = o2.concat(mm); }); return { out: o2.join('\n'), code: o2.length ? 0 : 1 }; }
      return { out: hit.join('\n'), code: hit.length ? 0 : 1 };
    }
    var nm = /^(head|tail)$/.test(w[0]) ? (w[1] === '-n' ? +w[2] : w[1] ? +String(w[1]).replace(/^-/, '') : 10) : null;
    if (w[0] === 'head') return { out: lines.slice(0, nm).join('\n') };
    if (w[0] === 'tail') return { out: lines.slice(-nm).join('\n') };
    if (w[0] === 'wc' && w[1] === '-l') return { out: String(lines.length) };
    return { err: 'kst lab: inside a quoted remote command only simple grep, head, tail and wc -l are simulated. Pipe on your side instead: ssh HOST CMD | grep ...', code: 2 };
  }
  function pkgMatch(pats) {
    var names = Object.keys(h.pkgs).sort();
    if (!pats.length) return names;
    var out = [];
    pats.forEach(function (p) { var re = new RegExp('^' + p.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.') + '$'); names.forEach(function (n) { if (re.test(n) && out.indexOf(n) < 0) out.push(n); }); });
    return out;
  }
  function dpkgL(pats) {
    var names = pkgMatch(pats).sort();
    var miss = pats.filter(function (p) { return !pkgMatch([p]).length; });
    if (!names.length) return { err: miss.map(function (p) { return 'dpkg-query: no packages found matching ' + p; }).join('\n'), code: 1 };
    var nw = 4, vw = 7;
    names.forEach(function (n) { nw = Math.max(nw, n.length); vw = Math.max(vw, h.pkgs[n].length); });
    function pd(s, n) { s = String(s); while (s.length < n) s += ' '; return s; }
    function eq(n) { var s = ''; while (s.length < n) s += '='; return s; }
    var L = ['Desired=Unknown/Install/Remove/Purge/Hold', '| Status=Not/Inst/Conf-files/Unpacked/halF-conf/Half-inst/trig-aWait/Trig-pend', '|/ Err?=(none)/Reinst-required (Status,Err: uppercase=bad)', '||/ ' + pd('Name', nw) + ' ' + pd('Version', vw) + ' Architecture Description', '+++-' + eq(nw) + '-' + eq(vw) + '-============-' + eq(50)];
    names.forEach(function (n) { L.push('ii  ' + pd(n, nw) + ' ' + pd(h.pkgs[n], vw) + ' ' + pd(/common|lsb-release/.test(n) ? 'all' : 'amd64', 12) + ' ' + (D.desc[n] || n + ' package')); });
    return { out: L.join('\n'), err: miss.map(function (p) { return 'dpkg-query: no packages found matching ' + p; }).join('\n'), code: miss.length ? 1 : 0 };
  }
  function runRemote(h, key, cmd) {
    cmd = cmd.replace(/\s*2>&1\s*$/, '').replace(/\s*2>\/dev\/null\s*$/, '');
    var w = words(cmd);
    if (w[0] === 'sudo') w.shift();
    var c = w[0] || '';
    if (h.win) {
      if (/httpd(\.exe)?$/i.test(c) && /^-v$/i.test(w[1] || '')) return { out: 'Server version: Apache/2.4.49 (Win64)\nApache Lounge VS16 Server built:   Sep 15 2021 12:34:51' };
      if (/httpd(\.exe)?$/i.test(c) && /^-V$/.test(w[1] || '')) return { out: 'Server version: Apache/2.4.49 (Win64)\nServer built:   Sep 15 2021 12:34:51\nServer\'s Module Magic Number: 20120211:105\nServer loaded:  APR 1.7.0, APR-UTIL 1.6.1\nCompiled using: APR 1.7.0, APR-UTIL 1.6.1\nArchitecture:   64-bit\nServer MPM:     WinNT\n -D HTTPD_ROOT="C:/Program Files/KestrelERP/web"\n -D SERVER_CONFIG_FILE="conf/httpd.conf"' };
      if (/^(type|Get-Content|gc|cat)$/i.test(c) && /VERSION\.txt$/i.test(w[1] || '')) return { out: 'KestrelERP web tier 11.2.0 (build 11.2.0.1187)\nBundled: Apache HTTP Server 2.4.49, OpenSSL 1.1.1k' };
      if (/^(hostname)$/i.test(c)) return { out: key.toUpperCase() };
      if (/^Get-HotFix$/i.test(c)) return { out: '\nSource        Description      HotFixID      InstalledBy          InstalledOn\n------        -----------      --------      -----------          -----------\n' + key.toUpperCase() + '    Update           KB5035849     NT AUTHORITY\\SYSTEM  1/14/2027 12:00:00 AM\n' + key.toUpperCase() + '    Security Update  KB5037765     NT AUTHORITY\\SYSTEM  2/12/2027 12:00:00 AM\n' };
      if (/^(dir|ls|Get-ChildItem)$/i.test(c)) return { out: '\n    Directory: C:\\Program Files\\KestrelERP\\web\\bin\n\nMode                 LastWriteTime         Length Name\n----                 -------------         ------ ----\n-a----         9/15/2021   12:34 PM          28672 httpd.exe\n-a----         9/15/2021   12:34 PM          20480 ab.exe\n-a----         9/15/2021   12:34 PM         114688 libapr-1.dll' };
      return { err: '\'' + c + '\' is not recognized as an internal or external command,\noperable program or batch file.\n(kst lab: on ' + key + ' try "C:\\Program Files\\KestrelERP\\web\\bin\\httpd.exe" -v, type "C:\\Program Files\\KestrelERP\\web\\VERSION.txt" or powershell Get-HotFix)', code: 1 };
    }
    if (c === 'powershell' || c === 'pwsh') return { err: 'bash: ' + c + ': command not found', code: 127 };
    if (c === 'hostname') return { out: key };
    if (c === 'uname') return { out: w[1] === '-r' ? h.kernel : 'Linux ' + key + ' ' + h.kernel + ' #1 SMP x86_64 GNU/Linux' };
    if (c === 'cat' && /os-release$|redhat-release$|lsb-release$/.test(w[1] || '')) return { out: h.rpm ? 'NAME="Red Hat Enterprise Linux"\nVERSION="9.4 (Plow)"\nID="rhel"\nVERSION_ID="9.4"\nPRETTY_NAME="' + h.os + '"' : 'PRETTY_NAME="' + h.os + '"\nNAME="Ubuntu"\nVERSION_CODENAME=' + h.rel + '\nID=ubuntu\nID_LIKE=debian' };
    if (c === 'lsb_release') { if (h.rpm) return { err: 'bash: lsb_release: command not found', code: 127 }; return { out: /-ds|-sd/.test(cmd) ? h.os : /-a/.test(cmd) ? 'No LSB modules are available.\nDistributor ID:\tUbuntu\nDescription:\t' + h.os + '\nRelease:\t' + (h.rel === 'focal' ? '20.04' : '22.04') + '\nCodename:\t' + h.rel : /-c/.test(cmd) ? 'Codename:\t' + h.rel : 'Description:\t' + h.os }; }
    if (c === 'dpkg' || c === 'dpkg-query' || c === 'apt' || c === 'apt-cache') {
      if (h.rpm) return { err: 'bash: ' + c + ': command not found (this is a Red Hat host: use rpm -q)', code: 127 };
      if (c === 'dpkg' && w[1] === '-l') return dpkgL(w.slice(2));
      if ((c === 'dpkg' && w[1] === '-s') || (c === 'dpkg-query' && w[1] === '-s')) { var n0 = w[2]; if (!h.pkgs[n0]) return { err: 'dpkg-query: package \'' + n0 + '\' is not installed and no information is available', code: 1 }; return { out: 'Package: ' + n0 + '\nStatus: install ok installed\nPriority: optional\nArchitecture: amd64\nVersion: ' + h.pkgs[n0] + '\nDescription: ' + (D.desc[n0] || n0) }; }
      if (c === 'dpkg-query' && /^-W/.test(w[1] || '')) { var names = pkgMatch(w.slice(w[1] === '-W' ? 2 : 2).filter(function (x) { return x.charAt(0) !== '-' && !/\$\{/.test(x); })); return { out: names.map(function (n) { return n + '\t' + h.pkgs[n]; }).join('\n') }; }
      if (c === 'dpkg' && w[1] === '--compare-versions') return { err: 'kst lab: run dpkg --compare-versions on KST-VSCAN-01 itself (no ssh needed).', code: 2 };
      if ((c === 'apt-cache' || c === 'apt') && w[1] === 'policy' && w[2]) { var v = h.pkgs[w[2]]; if (!v) return { out: 'N: Unable to locate package ' + w[2] }; return { out: w[2] + ':\n  Installed: ' + v + '\n  Candidate: ' + v + '\n  Version table:\n *** ' + v + ' 500\n        500 http://kst-apt-mirror.corp.kestrelmfg.example/ubuntu ' + h.rel + '-security/main amd64 Packages\n        100 /var/lib/dpkg/status' }; }
      return { err: 'kst lab: on ' + key + ' try dpkg -l PACKAGE, dpkg -s PACKAGE, dpkg-query -W PACKAGE or apt-cache policy PACKAGE', code: 2 };
    }
    if (c === 'rpm') {
      if (!h.rpm) return { err: 'bash: rpm: command not found (this is an Ubuntu host: use dpkg -l)', code: 127 };
      var flags = w.filter(function (x) { return x.charAt(0) === '-'; }).join(' '), pk = w.filter(function (x, j) { return j > 0 && x.charAt(0) !== '-'; });
      var full = function (n) { return n + '-' + h.pkgs[n] + '.x86_64'; };
      if (/--changelog/.test(flags)) { var cn = pk[0]; if (!h.pkgs[cn]) return { out: 'package ' + cn + ' is not installed', code: 1 }; if (!/^openssh/.test(cn)) return { out: '* Mon Jan 13 2027 Kestrel lab <lab@kestrelmfg.example> - ' + h.pkgs[cn] + '\n- Rebuild' }; return { out: D.rpmChangelog }; }
      if (/-qa|-aq|-q -a|-a -q/.test(flags + ' ' + w.slice(1).join(' ')) || (/-q/.test(flags) && /-a/.test(flags))) { var all = Object.keys(h.pkgs).sort(); if (pk.length) all = pkgMatch(pk); return { out: all.map(full).join('\n') }; }
      if (/^-q/.test(flags) || flags === '-qi' || /-q/.test(flags)) {
        if (!pk.length) return { err: 'rpm: no arguments given for query', code: 1 };
        var outs = [], code = 0;
        pk.forEach(function (n) { if (h.pkgs[n]) { if (/i/.test(flags)) outs.push('Name        : ' + n + '\nVersion     : ' + h.pkgs[n].split('-')[0] + '\nRelease     : ' + h.pkgs[n].split('-').slice(1).join('-') + '\nArchitecture: x86_64\nVendor      : Red Hat, Inc.'); else outs.push(full(n)); } else { outs.push('package ' + n + ' is not installed'); code = 1; } });
        return { out: outs.join('\n'), code: code };
      }
      return { err: 'kst lab: on ' + key + ' try rpm -q PACKAGE, rpm -qi PACKAGE, rpm -qa \'openssh*\' or rpm -q --changelog PACKAGE', code: 2 };
    }
    if (c === 'nginx' || c === '/usr/sbin/nginx') {
      if (!h.nginx) return { err: 'bash: nginx: command not found', code: 127 };
      if (w[1] === '-v') return { out: 'nginx version: nginx/1.18.0 (Ubuntu)' };
      if (w[1] === '-V') return { out: D.nginxV };
      return { err: 'kst lab: try nginx -v or nginx -V', code: 2 };
    }
    if (c === 'ls' && /\.ssh/.test(cmd) && /svc_scan/.test(cmd)) return h.noSvcScan ? { err: 'ls: cannot access \'/home/svc_scan/.ssh\': No such file or directory', code: 2 } : { out: 'total 4\n-rw------- 1 svc_scan svc_scan 98 Feb  2 09:14 authorized_keys' };
    if (c === 'id' && w[1] === 'svc_scan') return h.noSvcScan ? { err: 'id: \u2018svc_scan\u2019: no such user', code: 1 } : { out: 'uid=1100(svc_scan) gid=1100(svc_scan) groups=1100(svc_scan)' };
    if (c === 'systemctl' || c === 'service' || c === 'apt-get' || c === 'yum' || c === 'dnf' || c === 'reboot' || c === 'rm') return { err: 'kst lab: read-only validation access. Changes on ' + key + ' go through a change request, not the SOC.', code: 1 };
    return { err: 'bash: ' + c + ': command not found\n(kst lab: on ' + key + ' the simulated commands are ' + (h.rpm ? 'rpm, cat /etc/os-release, uname, hostname' : 'dpkg, dpkg-query, apt-cache policy, lsb_release, cat /etc/os-release, uname, hostname' + (h.nginx ? ', nginx -v/-V' : '')) + ')', code: 127 };
  }
}
  },
  "dpkg": {
   "summary": "Compare Debian package versions: dpkg --compare-versions A OP B",
   "usage": "dpkg --compare-versions VERSION1 lt|le|eq|ne|ge|gt VERSION2",
   "fn": function dpkgFn(args, ctx) {
  function order(c) { if (!c || /\d/.test(c)) return 0; if (/[A-Za-z]/.test(c)) return c.charCodeAt(0); if (c === '~') return -1; return c.charCodeAt(0) + 256; }
  function part(x, y) {
    var i = 0, j = 0;
    while (i < x.length || j < y.length) {
      var fd = 0;
      while ((i < x.length && !/\d/.test(x.charAt(i))) || (j < y.length && !/\d/.test(y.charAt(j)))) { var ac = order(x.charAt(i)), bc = order(y.charAt(j)); if (ac !== bc) return ac - bc; i++; j++; }
      while (x.charAt(i) === '0') i++;
      while (y.charAt(j) === '0') j++;
      while (/\d/.test(x.charAt(i)) && /\d/.test(y.charAt(j))) { if (!fd) fd = x.charCodeAt(i) - y.charCodeAt(j); i++; j++; }
      if (/\d/.test(x.charAt(i))) return 1;
      if (/\d/.test(y.charAt(j))) return -1;
      if (fd) return fd;
    }
    return 0;
  }
  function split(v) { var e = 0, m = /^(\d+):(.*)$/.exec(v); if (m) { e = +m[1]; v = m[2]; } var d = v.lastIndexOf('-'); return { e: e, u: d >= 0 ? v.slice(0, d) : v, r: d >= 0 ? v.slice(d + 1) : '' }; }
  function cmp(a, b) { var A = split(a), B = split(b); if (A.e !== B.e) return A.e - B.e; return part(A.u, B.u) || part(A.r, B.r); }
  if (args[0] === '--compare-versions') {
    if (args.length !== 4) return { err: 'dpkg: error: --compare-versions takes three arguments: <version> <relation> <version>\n\nType dpkg --help for help about installing and deinstalling packages [*];\nUse \'apt\' or \'aptitude\' for user-friendly package management;', code: 2 };
    var a = args[1], op = args[2], b = args[3];
    if (!/^[0-9]/.test(a.replace(/^\d+:/, '')) || !/^[0-9]/.test(b.replace(/^\d+:/, ''))) return { err: 'dpkg: warning: version \'' + (/^[0-9]/.test(a.replace(/^\d+:/, '')) ? b : a) + '\' has bad syntax: version number does not start with digit', code: 2 };
    var r = cmp(a, b);
    var ok = { lt: r < 0, le: r <= 0, eq: r === 0, ne: r !== 0, ge: r >= 0, gt: r > 0, '<<': r < 0, '<=': r <= 0, '=': r === 0, '>=': r >= 0, '>>': r > 0 }[op];
    if (ok === undefined) return { err: 'dpkg: error: --compare-versions bad relation \'' + op + '\'', code: 2 };
    return { out: '', code: ok ? 0 : 1 };
  }
  if (args[0] === '-l') return { out: 'Desired=Unknown/Install/Remove/Purge/Hold\n| Status=Not/Inst/Conf-files/Unpacked/halF-conf/Half-inst/trig-aWait/Trig-pend\n|/ Err?=(none)/Reinst-required (Status,Err: uppercase=bad)\n||/ Name           Version             Architecture Description\n+++-==============-===================-============-==============================================\nii  nmap           7.95-1kst1          amd64        The Network Mapper\nii  openssh-client 1:8.9p1-3ubuntu0.13 amd64        secure shell (SSH) client, for secure access to remote machines' };
  return { err: 'kst lab: on KST-VSCAN-01 use dpkg --compare-versions A OP B (OP: lt le eq ne ge gt), then check the exit code:\n  dpkg --compare-versions 1:8.9p1-3ubuntu0.13 ge 1:8.9p1-3ubuntu0.10 && echo patched || echo vulnerable\nTo list packages on a server, run dpkg over ssh: ssh kst-web-01 dpkg -l openssh-server', code: 2 };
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
  }
 }
});
