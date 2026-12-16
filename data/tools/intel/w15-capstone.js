SOC_TOOLS.registerData('intel', 'w15-capstone', {
 "title": "Capstone: share the INC-2027-0419-01 indicators",
 "today": "2027-04-22",
 "intro": "Thursday 22 April 2027. Day 4 of the capstone. A Tier 1 analyst started a draft event for INC-2027-0419-01 on Monday night (event 517). It is not published. MFG-ISAC, the manufacturing sharing community Kestrel belongs to, runs a members-only feed that Kestrel subscribed to but never enabled.\n\nReview the draft against the Kestrel MISP standard (attacker-controlled values get the IDS flag; Kestrel's own systems and approved vendor services never do), check what the community already knows, then build and publish your own event for the incident.",
 "guideTitle": "Capstone Day 4: intelligence",
 "guide": [
  {
   "text": "Open the draft event 517 and read every attribute, its comment and any warninglist hit.",
   "check": "opened"
  },
  {
   "text": "On Sync Actions, List Feeds, enable the MFG-ISAC members feed and fetch it. Return to event 517 and follow a correlation.",
   "check": "feed"
  },
  {
   "text": "Search for the exfiltration domain and the tunnel hash across all events.",
   "check": "search"
  },
  {
   "text": "Create your own event for INC-2027-0419-01 with the indicators from your case.",
   "check": "created"
  },
  {
   "text": "Add the attributes. Turn the IDS flag off for anything that is not attacker-controlled.",
   "check": "idsoff"
  },
  {
   "text": "Tag it tlp:amber and attach the BRASS LANTERN cluster and the ATT&CK techniques you can prove.",
   "check": "cluster"
  },
  {
   "text": "Publish the event and open Download as... to read the STIX 2.1 bundle.",
   "check": "export"
  }
 ],
 "warninglists": [
  {
   "name": "Kestrel Manufacturing public IP addresses",
   "type": "cidr",
   "description": "Kestrel's own internet-facing addresses: egress, web server, VPN and mail gateway. Victim infrastructure, never an indicator.",
   "values": [
    "203.0.113.5/32",
    "203.0.113.10/32",
    "203.0.113.12/32",
    "203.0.113.15/32"
   ]
  },
  {
   "name": "Kestrel approved vendor services",
   "type": "cidr",
   "description": "Vendor services Kestrel systems are approved to reach (vendor management register VM-2026-14).",
   "values": [
    "192.0.2.228/32",
    "192.0.2.214/32",
    "192.0.2.217/32"
   ]
  },
  {
   "name": "Kestrel approved vendor hostnames",
   "type": "hostname",
   "description": "Hostnames of approved vendor services.",
   "values": [
    "license.heartlandbc.example",
    "edr.sensorcloud.example",
    "login.cloudid.example"
   ]
  },
  {
   "name": "Kestrel corporate domains",
   "type": "hostname",
   "description": "Kestrel's own domains.",
   "values": [
    "kestrelmfg.example",
    "kestrelmfg.onmicrosoft.com",
    "corp.kestrelmfg.example"
   ]
  }
 ],
 "galaxy": [
  {
   "id": "brass-lantern",
   "galaxy": "threat-actor",
   "name": "BRASS LANTERN",
   "description": "Fictional actor tracked by MFG-ISAC since 2026. Gets in through vendors' remote access accounts at manufacturers, steals engineering drawings and specifications, and has probed plant networks. No destructive activity reported.",
   "meta": {
    "country": "Unknown",
    "first-seen": "2026-08",
    "target-category": "Industrial manufacturing, defense supply chain",
    "suspected-motivation": "Espionage (intellectual property)"
   },
   "synonyms": [
    "MFG-TG-07"
   ],
   "stix_motivation": "organizational-gain"
  },
  {
   "id": "rclone",
   "galaxy": "tool",
   "name": "Rclone",
   "description": "Legitimate command-line cloud sync tool, often renamed and used for exfiltration."
  },
  {
   "id": "mimikatz",
   "galaxy": "tool",
   "name": "Mimikatz",
   "description": "Credential theft tool: LSASS secrets, pass the hash, DCSync."
  },
  {
   "id": "T1133",
   "galaxy": "mitre-attack-pattern",
   "name": "External Remote Services",
   "tactic": "Initial Access"
  },
  {
   "id": "T1078",
   "galaxy": "mitre-attack-pattern",
   "name": "Valid Accounts",
   "tactic": "Initial Access"
  },
  {
   "id": "T1199",
   "galaxy": "mitre-attack-pattern",
   "name": "Trusted Relationship",
   "tactic": "Initial Access"
  },
  {
   "id": "T1003.001",
   "galaxy": "mitre-attack-pattern",
   "name": "OS Credential Dumping: LSASS Memory",
   "tactic": "Credential Access"
  },
  {
   "id": "T1550.002",
   "galaxy": "mitre-attack-pattern",
   "name": "Use Alternate Authentication Material: Pass the Hash",
   "tactic": "Lateral Movement"
  },
  {
   "id": "T1003.006",
   "galaxy": "mitre-attack-pattern",
   "name": "OS Credential Dumping: DCSync",
   "tactic": "Credential Access"
  },
  {
   "id": "T1053.005",
   "galaxy": "mitre-attack-pattern",
   "name": "Scheduled Task/Job: Scheduled Task",
   "tactic": "Persistence"
  },
  {
   "id": "T1572",
   "galaxy": "mitre-attack-pattern",
   "name": "Protocol Tunneling",
   "tactic": "Command and Control"
  },
  {
   "id": "T1039",
   "galaxy": "mitre-attack-pattern",
   "name": "Data from Network Shared Drive",
   "tactic": "Collection"
  },
  {
   "id": "T1560.001",
   "galaxy": "mitre-attack-pattern",
   "name": "Archive Collected Data: Archive via Utility",
   "tactic": "Collection"
  },
  {
   "id": "T1567.002",
   "galaxy": "mitre-attack-pattern",
   "name": "Exfiltration Over Web Service: Exfiltration to Cloud Storage",
   "tactic": "Exfiltration"
  },
  {
   "id": "T1021.001",
   "galaxy": "mitre-attack-pattern",
   "name": "Remote Services: Remote Desktop Protocol",
   "tactic": "Lateral Movement"
  },
  {
   "id": "T1070.004",
   "galaxy": "mitre-attack-pattern",
   "name": "Indicator Removal: File Deletion",
   "tactic": "Stealth"
  },
  {
   "id": "T1552.001",
   "galaxy": "mitre-attack-pattern",
   "name": "Unsecured Credentials: Credentials In Files",
   "tactic": "Credential Access"
  },
  {
   "id": "T1098.005",
   "galaxy": "mitre-attack-pattern",
   "name": "Account Manipulation: Device Registration",
   "tactic": "Persistence"
  },
  {
   "id": "T1098.001",
   "galaxy": "mitre-attack-pattern",
   "name": "Account Manipulation: Additional Cloud Credentials",
   "tactic": "Persistence"
  },
  {
   "id": "T1530",
   "galaxy": "mitre-attack-pattern",
   "name": "Data from Cloud Storage",
   "tactic": "Collection"
  },
  {
   "id": "T1078.004",
   "galaxy": "mitre-attack-pattern",
   "name": "Valid Accounts: Cloud Accounts",
   "tactic": "Initial Access"
  }
 ],
 "events": [
  {
   "id": 517,
   "orgc": "Kestrel SOC",
   "org": "Kestrel SOC",
   "date": "2027-04-19",
   "info": "DRAFT INC-2027-0419-01: vendor VPN account used for intrusion and data theft (Tier 1 notes, not reviewed)",
   "threat_level": 1,
   "analysis": 0,
   "distribution": 0,
   "published": false,
   "tags": [
    "tlp:amber",
    "workflow:state=\"draft\""
   ],
   "galaxies": [],
   "report": "Draft started by the night-shift Tier 1 analyst on Monday 19 April from the alert queue. Not reviewed. Several values were copied from the edge firewall without checking what they are.",
   "attributes": [
    {
     "category": "Network activity",
     "type": "ip-src",
     "value": "192.0.2.147",
     "to_ids": true,
     "comment": "VPN source for vnd_heartland, Sunday"
    },
    {
     "category": "Network activity",
     "type": "ip-src",
     "value": "203.0.113.112",
     "to_ids": true,
     "comment": "VPN source for vnd_heartland, Monday"
    },
    {
     "category": "Network activity",
     "type": "ip-dst",
     "value": "192.0.2.163",
     "to_ids": true,
     "comment": "Large upload from KST-ENG-WS-012"
    },
    {
     "category": "Network activity",
     "type": "domain",
     "value": "files.hvac-telemetry.example",
     "to_ids": true,
     "comment": "SNI of the upload sessions"
    },
    {
     "category": "Network activity",
     "type": "ip-dst",
     "value": "192.0.2.228",
     "to_ids": true,
     "comment": "KST-ENG-WS-012 connected here every six hours"
    },
    {
     "category": "Network activity",
     "type": "ip-src",
     "value": "203.0.113.5",
     "to_ids": true,
     "comment": "Source IP of the first anovak sign-in after the password change"
    },
    {
     "category": "Payload installation",
     "type": "sha256",
     "value": "50254c29b4d4c233e5ff7ef7ae8a9e60c25805a2ec659442f690b05df1218c19",
     "to_ids": true,
     "comment": "hbctun.exe, run by the \\HBC\\HbcUpdate task"
    },
    {
     "category": "Payload installation",
     "type": "filename",
     "value": "hbctun.exe",
     "to_ids": false,
     "comment": "Name may change"
    },
    {
     "category": "Artifacts dropped",
     "type": "sha256",
     "value": "4aaefe8de26b2c4b0c1b978b3e7f62ba13a0c1db1d1ac1241b7ab2f0c89d5345",
     "to_ids": true,
     "comment": "hbcdiag.exe"
    },
    {
     "category": "Network activity",
     "type": "user-agent",
     "value": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
     "to_ids": false,
     "comment": "User agent of the attacker's calls with anovak's keys"
    },
    {
     "category": "Internal reference",
     "type": "text",
     "value": "Victim hosts KST-ENG-WS-012 and KST-OT-JMP-01; accounts vnd_heartland, adm_jsmith, anovak",
     "to_ids": false,
     "comment": "Victim data: never share outside Kestrel"
    }
   ]
  }
 ],
 "feeds": [
  {
   "id": "mfg-isac",
   "name": "MFG-ISAC members feed",
   "provider": "MFG-ISAC (fictional)",
   "format": "misp",
   "url": "https://feeds.mfg-isac.example/members/",
   "enabled": false,
   "fetched": false,
   "tag": "tlp:amber",
   "description": "Members-only sharing from the manufacturing ISAC. Subscribed in 2026, never enabled.",
   "events": [
    {
     "id": 518,
     "orgc": "MFG-ISAC",
     "org": "Kestrel SOC",
     "date": "2027-04-14",
     "info": "BRASS LANTERN: vendor remote access used to steal engineering data at member manufacturers (fictional)",
     "threat_level": 1,
     "analysis": 2,
     "distribution": 1,
     "published": true,
     "tags": [
      "tlp:amber",
      "admiralty-scale:source-reliability=\"b\"",
      "admiralty-scale:information-credibility=\"2\""
     ],
     "galaxies": [
      {
       "cluster": "brass-lantern",
       "comment": "Attribution by MFG-ISAC, moderate confidence"
      },
      {
       "cluster": "rclone"
      },
      {
       "cluster": "mimikatz"
      },
      {
       "cluster": "T1133"
      },
      {
       "cluster": "T1078"
      },
      {
       "cluster": "T1199"
      },
      {
       "cluster": "T1003.001"
      },
      {
       "cluster": "T1550.002"
      },
      {
       "cluster": "T1003.006"
      },
      {
       "cluster": "T1053.005"
      },
      {
       "cluster": "T1572"
      },
      {
       "cluster": "T1039"
      },
      {
       "cluster": "T1560.001"
      },
      {
       "cluster": "T1567.002"
      },
      {
       "cluster": "T1021.001"
      },
      {
       "cluster": "T1070.004"
      }
     ],
     "report": "Two members (an HVAC equipment maker and a valve manufacturer) report intrusions in March and April 2027 that began with a building-controls vendor's shared VPN account. In both cases the actor used RDP to reach a workstation that runs the vendor's software, dumped LSASS, used pass the hash and DCSync, copied engineering drawings from a file share, compressed them with 7-Zip and uploaded them with a renamed Rclone over WebDAV.\n\nA tunnel tool installed as a scheduled task connected back to the actor on TCP 8443 with a self-signed certificate. Member B also saw RDP attempts toward its plant DMZ.\n\nMembers that use the same vendor should check VPN logs for the listed source address and for client names starting DESKTOP-.",
     "attributes": [
      {
       "category": "Network activity",
       "type": "ip-src",
       "value": "192.0.2.147",
       "to_ids": true,
       "comment": "VPN logons at member A, 9 April",
       "first_seen": "2027-04-09",
       "last_seen": "2027-04-11"
      },
      {
       "category": "Network activity",
       "type": "ip-src",
       "value": "192.0.2.94",
       "to_ids": true,
       "comment": "VPN logons at member B",
       "first_seen": "2027-03-22",
       "last_seen": "2027-03-24"
      },
      {
       "category": "Network activity",
       "type": "domain",
       "value": "files.hvac-telemetry.example",
       "to_ids": true,
       "comment": "WebDAV upload host"
      },
      {
       "category": "Network activity",
       "type": "ip-dst",
       "value": "192.0.2.163",
       "to_ids": true,
       "comment": "Resolves for the upload host"
      },
      {
       "category": "Network activity",
       "type": "url",
       "value": "https://files.hvac-telemetry.example/remote.php/dav/files/",
       "to_ids": true,
       "comment": "Rclone WebDAV path"
      },
      {
       "category": "Payload installation",
       "type": "sha256",
       "value": "50254c29b4d4c233e5ff7ef7ae8a9e60c25805a2ec659442f690b05df1218c19",
       "to_ids": true,
       "comment": "Tunnel tool; seen as hvacsvc.exe at member A"
      },
      {
       "category": "Payload installation",
       "type": "filename",
       "value": "hvacsvc.exe",
       "to_ids": false,
       "comment": "Name at member A"
      },
      {
       "category": "Other",
       "type": "text",
       "value": "Self-signed certificate CN on the tunnel: hbc-gateway",
       "to_ids": false,
       "comment": "Seen at both members"
      },
      {
       "category": "Other",
       "type": "text",
       "value": "Attacker VPN client names: DESKTOP-7Q2M4KD, DESKTOP-K19Q2ZT",
       "to_ids": false,
       "comment": ""
      }
     ]
    }
   ]
  },
  {
   "id": "osint-c2",
   "name": "OSINT C2 tracker",
   "provider": "Open C2 Watch (fictional)",
   "format": "csv",
   "url": "https://feeds.c2watch.example/daily.csv",
   "enabled": true,
   "fetched": true,
   "tag": "tlp:clear",
   "description": "Volunteer list of command-and-control servers. Unrated source.",
   "events": [
    {
     "id": 519,
     "orgc": "Open C2 Watch",
     "org": "Kestrel SOC",
     "date": "2027-04-20",
     "info": "OSINT feed: C2 servers reported 2027-04-20",
     "threat_level": 3,
     "analysis": 2,
     "distribution": 3,
     "published": true,
     "tags": [
      "tlp:clear",
      "admiralty-scale:source-reliability=\"f\""
     ],
     "attributes": [
      {
       "category": "Network activity",
       "type": "ip-dst",
       "value": "198.51.100.201",
       "to_ids": true,
       "comment": "Commodity loader C2"
      },
      {
       "category": "Network activity",
       "type": "ip-dst",
       "value": "203.0.113.23",
       "to_ids": true,
       "comment": "Beacon C2, self-signed CN=localhost"
      },
      {
       "category": "Network activity",
       "type": "domain",
       "value": "api.pulse-telemetry.test",
       "to_ids": true,
       "comment": "Beacon C2"
      }
     ]
    }
   ]
  }
 ]
});
