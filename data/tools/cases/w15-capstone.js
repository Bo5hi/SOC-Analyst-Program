SOC_TOOLS.registerData('cases', 'w15-capstone', {
 "title": "Capstone: your INC-2027-0419-01 case",
 "intro": "Your case file for the whole capstone. Day 1: create the incident case from the earliest alert that belongs to the breach and merge every other breach alert into it, leaving the unrelated alerts out. Days 2 to 4: add observables, tasks and a timeline entry for every fact you prove, with its UTC time and source. Day 4: resolve the case and open the report view.",
 "guideTitle": "Capstone case checklist",
 "guide": [
  {
   "text": "Read all ten alerts in the queue before you open a case.",
   "check": "alerts"
  },
  {
   "text": "Create a case from the earliest breach alert (Account compromise or Malware template).",
   "check": "case_from_alert"
  },
  {
   "text": "Merge the other breach alerts into it. Ignore the ones that are not part of the breach.",
   "check": "merged"
  },
  {
   "text": "Assign the case to yourself, set TLP:AMBER and start it.",
   "check": "assigned"
  },
  {
   "text": "Mark attacker-controlled observables as IOC.",
   "check": "flags"
  },
  {
   "text": "Add a timeline entry for every proven step, with tactic and technique.",
   "check": "timeline"
  },
  {
   "text": "Log your containment actions in tasks as you take them.",
   "check": "task_log"
  },
  {
   "text": "Resolve the case and open the report view.",
   "check": "report"
  }
 ],
 "now": "2027-04-19T13:35:00Z",
 "assignees": [
  "You",
  "mchen",
  "dwhitfield",
  "pnatarajan"
 ],
 "cases": [
  {
   "id": 27,
   "title": "VPN: repeated failed logons for vendor account vnd_heartland",
   "severity": 1,
   "tlp": "AMBER",
   "pap": "AMBER",
   "status": "Resolved",
   "assignee": "mchen",
   "tags": [
    "vpn",
    "vendor"
   ],
   "created": "2027-03-29T23:58:00Z",
   "template": "",
   "description": "Three failed VPN logons for vnd_heartland at 23:51 to 23:52 UTC on 29 March. Lockout threshold not reached; no successful logon.",
   "tasks": [
    {
     "group": "Triage",
     "title": "Confirm with the vendor",
     "status": "Completed",
     "assignee": "mchen",
     "logs": [
      {
       "at": "2027-03-30T14:20:00Z",
       "by": "mchen",
       "text": "Heartland service manager: a technician mistyped the password from home. Closing."
      }
     ]
    }
   ],
   "observables": [
    {
     "type": "user-account",
     "value": "vnd_heartland",
     "ioc": false,
     "sighted": true,
     "tags": [
      "vendor"
     ],
     "desc": "Shared Heartland Building Controls login"
    },
    {
     "type": "ip",
     "value": "192.0.2.147",
     "ioc": false,
     "sighted": true,
     "tags": [],
     "desc": "Source of the failed logons"
    }
   ],
   "timeline": [
    {
     "id": "e1",
     "at": "2027-03-29T23:51:12Z",
     "title": "First failed VPN logon for vnd_heartland",
     "source": "KST-VPN-01",
     "tactic": "",
     "technique": ""
    }
   ],
   "alerts": [],
   "resolution": {
    "status": "False positive",
    "impact": "No impact",
    "summary": "Failed logons only. Vendor explanation accepted. Recommendation to require MFA for vendor VPN accounts sent to Facilities; declined because the technicians share the login.",
    "at": "2027-03-30T15:10:00Z"
   },
   "history": []
  }
 ],
 "alerts": [
  {
   "id": "ALR-15101",
   "source": "KST-VPN-01 (DR-12)",
   "type": "vpn-anomaly",
   "date": "2027-04-18T06:41:20Z",
   "severity": 2,
   "title": "KST-15101 Vendor account VPN logon from a new source",
   "description": "vnd_heartland session_start from 192.0.2.147, client DESKTOP-7Q2M4KD, MFA not required. Not seen in 30 days.",
   "observables": [
    {
     "type": "user-account",
     "value": "vnd_heartland",
     "ioc": false,
     "sighted": false,
     "tags": [],
     "desc": ""
    },
    {
     "type": "ip",
     "value": "192.0.2.147",
     "ioc": false,
     "sighted": false,
     "tags": [],
     "desc": ""
    },
    {
     "type": "hostname",
     "value": "DESKTOP-7Q2M4KD",
     "ioc": false,
     "sighted": false,
     "tags": [],
     "desc": ""
    }
   ],
   "status": "New"
  },
  {
   "id": "ALR-15102",
   "source": "Kestrel EDR (DR-07)",
   "type": "edr-detection",
   "date": "2027-04-18T06:58:15Z",
   "severity": 2,
   "title": "KST-15102 LSASS memory read by a non-system process",
   "description": "DET-15001 on KST-ENG-WS-012, user KESTREL\\vnd_heartland.",
   "observables": [
    {
     "type": "hostname",
     "value": "KST-ENG-WS-012",
     "ioc": false,
     "sighted": false,
     "tags": [],
     "desc": ""
    },
    {
     "type": "user-account",
     "value": "vnd_heartland",
     "ioc": false,
     "sighted": false,
     "tags": [],
     "desc": ""
    },
    {
     "type": "filename",
     "value": "mdmp.bin",
     "ioc": false,
     "sighted": false,
     "tags": [],
     "desc": ""
    }
   ],
   "status": "New"
  },
  {
   "id": "ALR-15103",
   "source": "Entra ID Protection (DR-40)",
   "type": "risky-sign-in",
   "date": "2027-04-18T07:52:41Z",
   "severity": 2,
   "title": "KST-15103 Unfamiliar sign-in properties: anovak",
   "description": "Sign-in from 192.0.2.147 (Frankfurt, DE) with MFA satisfied.",
   "observables": [
    {
     "type": "mail",
     "value": "anovak@kestrelmfg.example",
     "ioc": false,
     "sighted": false,
     "tags": [],
     "desc": ""
    },
    {
     "type": "ip",
     "value": "192.0.2.147",
     "ioc": false,
     "sighted": false,
     "tags": [],
     "desc": ""
    },
    {
     "type": "hostname",
     "value": "KST-ENG-WS-012",
     "ioc": false,
     "sighted": false,
     "tags": [],
     "desc": "Device on the previous sign-in"
    }
   ],
   "status": "New"
  },
  {
   "id": "ALR-15104",
   "source": "GuardDuty (DR-41)",
   "type": "cloud-finding",
   "date": "2027-04-18T08:25:13Z",
   "severity": 2,
   "title": "KST-15104 Persistence:IAMUser/AnomalousBehavior on anovak",
   "description": "CreateAccessKey called by IAM user anovak from 192.0.2.147.",
   "observables": [
    {
     "type": "user-account",
     "value": "anovak",
     "ioc": false,
     "sighted": false,
     "tags": [],
     "desc": ""
    },
    {
     "type": "ip",
     "value": "192.0.2.147",
     "ioc": false,
     "sighted": false,
     "tags": [],
     "desc": ""
    },
    {
     "type": "other",
     "value": "AKIA4KSTQ6WENG7V2XRT",
     "ioc": false,
     "sighted": false,
     "tags": [],
     "desc": "Access key that made the call"
    }
   ],
   "status": "New"
  },
  {
   "id": "ALR-15105",
   "source": "Edge firewall (DR-22)",
   "type": "large-upload",
   "date": "2027-04-18T09:45:02Z",
   "severity": 2,
   "title": "KST-15105 More than 1 GB to a first-seen destination",
   "description": "10.10.30.42 sent 1.34 GB to 192.0.2.163:443 in three sessions.",
   "observables": [
    {
     "type": "ip",
     "value": "192.0.2.163",
     "ioc": false,
     "sighted": false,
     "tags": [],
     "desc": ""
    },
    {
     "type": "domain",
     "value": "files.hvac-telemetry.example",
     "ioc": false,
     "sighted": false,
     "tags": [],
     "desc": ""
    },
    {
     "type": "hostname",
     "value": "KST-ENG-WS-012",
     "ioc": false,
     "sighted": false,
     "tags": [],
     "desc": ""
    }
   ],
   "status": "New"
  },
  {
   "id": "ALR-15106",
   "source": "Edge firewall (DR-22)",
   "type": "large-upload",
   "date": "2027-04-18T04:00:12Z",
   "severity": 2,
   "title": "KST-15106 More than 1 GB to a first-seen destination",
   "description": "10.20.6.10 sent 2.74 GB to 198.51.100.215:443.",
   "observables": [
    {
     "type": "hostname",
     "value": "KST-BKP-01",
     "ioc": false,
     "sighted": false,
     "tags": [],
     "desc": ""
    },
    {
     "type": "ip",
     "value": "198.51.100.215",
     "ioc": false,
     "sighted": false,
     "tags": [],
     "desc": ""
    },
    {
     "type": "domain",
     "value": "backup.vaultco.example",
     "ioc": false,
     "sighted": false,
     "tags": [],
     "desc": ""
    }
   ],
   "status": "New"
  },
  {
   "id": "ALR-15107",
   "source": "Splunk (DR-50)",
   "type": "lateral-movement",
   "date": "2027-04-19T13:07:44Z",
   "severity": 3,
   "title": "KST-15107 First-seen source for RDP to OT jump host",
   "description": "KST-ENG-WS-012 to KST-OT-JMP-01 on 3389, account adm_jsmith.",
   "observables": [
    {
     "type": "hostname",
     "value": "KST-ENG-WS-012",
     "ioc": false,
     "sighted": false,
     "tags": [],
     "desc": ""
    },
    {
     "type": "hostname",
     "value": "KST-OT-JMP-01",
     "ioc": false,
     "sighted": false,
     "tags": [],
     "desc": ""
    },
    {
     "type": "user-account",
     "value": "adm_jsmith",
     "ioc": false,
     "sighted": false,
     "tags": [],
     "desc": ""
    }
   ],
   "status": "New"
  },
  {
   "id": "ALR-15108",
   "source": "OT boundary firewall (DR-51)",
   "type": "ot-recon",
   "date": "2027-04-19T13:16:31Z",
   "severity": 3,
   "title": "KST-15108 Modbus/TCP attempts from an OT jump host",
   "description": "10.50.0.5 to 10.50.10.0/24 on TCP 502, denied by R-240.",
   "observables": [
    {
     "type": "hostname",
     "value": "KST-OT-JMP-01",
     "ioc": false,
     "sighted": false,
     "tags": [],
     "desc": ""
    },
    {
     "type": "ip",
     "value": "10.50.0.5",
     "ioc": false,
     "sighted": false,
     "tags": [],
     "desc": ""
    }
   ],
   "status": "New"
  },
  {
   "id": "ALR-15109",
   "source": "Entra ID (DR-04)",
   "type": "password-spray",
   "date": "2027-04-18T19:22:05Z",
   "severity": 1,
   "title": "KST-15109 Password spray against Microsoft 365",
   "description": "41 accounts, one attempt each, from 203.0.113.111. Smart lockout; no success.",
   "observables": [
    {
     "type": "ip",
     "value": "203.0.113.111",
     "ioc": false,
     "sighted": false,
     "tags": [],
     "desc": ""
    }
   ],
   "status": "New"
  },
  {
   "id": "ALR-15110",
   "source": "Kestrel EDR (DR-05)",
   "type": "edr-detection",
   "date": "2027-04-19T12:12:30Z",
   "severity": 1,
   "title": "KST-15110 Scheduled task created on KST-ENG-WS-003",
   "description": "\\HBC Software\\HBCStudio License Check re-registered during the HBCStudio 4.2.1 update.",
   "observables": [
    {
     "type": "hostname",
     "value": "KST-ENG-WS-003",
     "ioc": false,
     "sighted": false,
     "tags": [],
     "desc": ""
    },
    {
     "type": "user-account",
     "value": "adm_kjensen",
     "ioc": false,
     "sighted": false,
     "tags": [],
     "desc": ""
    },
    {
     "type": "filename",
     "value": "HBCLicense.exe",
     "ioc": false,
     "sighted": false,
     "tags": [],
     "desc": ""
    }
   ],
   "status": "New"
  }
 ]
});
