SOC_TOOLS.registerData('attack', 'w15-capstone', {
 "title": "Week 15 capstone: map INC-2027-0419-01",
 "summary": "Kestrel's detection inventory and the MFG-ISAC BRASS LANTERN profile as layers, plus an empty layer for your own mapping of the intrusion.",
 "week": 15,
 "intro": "Day 4 of the capstone. The layer \"Kestrel detections (April 2027)\" scores 1 for every technique with an enabled rule. Rules in Testing or Disabled have a comment and no score, so they do not count when you create layers from other layers.\n\nThe layer \"BRASS LANTERN (MFG-ISAC 518)\" holds the techniques the ISAC reported for this actor.\n\nBuild your own layer from your case timeline in \"INC-2027-0419-01 (your mapping)\": score each technique you can prove 1 to 3 by how central it was, and put the evidence (host, time, log) in the comment. Then use Create Layer from Other Layers (for example c > 0 and a == 0) to find which of the intrusion's techniques Kestrel could not have detected. The Navigator does not save your layer, so finish in one sitting.",
 "layers": [
  {
   "name": "Kestrel detections (April 2027)",
   "description": "Enabled rules scored 1. Testing and Disabled rules: comment only.",
   "gradient": {
    "min": 0,
    "max": 1,
    "colors": [
     "#ffffff",
     "#66bb6a"
    ]
   },
   "legend": [
    {
     "label": "1 = enabled rule",
     "color": "#66bb6a"
    }
   ],
   "techniques": [
    {
     "id": "T1566.001",
     "score": 1,
     "comment": "DR-01 Email gateway: malicious attachment verdict (Enabled)"
    },
    {
     "id": "T1566.002",
     "score": 1,
     "comment": "DR-02 Proxy: credential phishing URL clicked (Enabled)"
    },
    {
     "id": "T1059.001",
     "score": 1,
     "comment": "DR-03 EDR: encoded PowerShell or download cradle (Enabled)"
    },
    {
     "id": "T1110.003",
     "score": 1,
     "comment": "DR-04 SIEM: one source, failed logons to many accounts (Enabled)"
    },
    {
     "id": "T1053.005",
     "score": 1,
     "comment": "DR-05 EDR: scheduled task created by Office or a script host (Enabled). Fires only when the parent is an Office application or a script host (wscript.exe, cscript.exe); schtasks.exe started from cmd.exe does not match."
    },
    {
     "id": "T1486",
     "score": 1,
     "comment": "DR-06 EDR: mass file encryption behavior (Enabled)"
    },
    {
     "id": "T1003.001",
     "score": 1,
     "comment": "DR-07 EDR: LSASS memory read by a non-system process (Enabled 2027-02-01, alerts at Medium)"
    },
    {
     "id": "T1490",
     "score": 1,
     "comment": "DR-09 EDR: vssadmin delete shadows (Enabled)"
    },
    {
     "id": "T1133",
     "score": 1,
     "comment": "DR-12 VPN: vendor account logon from a source not seen in 30 days (Enabled, Medium)"
    },
    {
     "id": "T1567.002",
     "score": 1,
     "comment": "DR-22 Edge firewall: more than 1 GB to a first-seen destination in 24 hours (Enabled, Medium)"
    },
    {
     "id": "T1078.004",
     "score": 1,
     "comment": "DR-40 Entra ID Protection: risky sign-in (Enabled)"
    },
    {
     "id": "T1098.001",
     "score": 1,
     "comment": "DR-41 GuardDuty: IAM anomalous behavior findings forwarded (Enabled)"
    },
    {
     "id": "T1021.001",
     "score": 1,
     "comment": "DR-50 SIEM: first-seen source for RDP to an OT jump host (Enabled, High)"
    },
    {
     "id": "T1046",
     "score": 1,
     "comment": "DR-51 OT firewall: TCP 502 from the OT DMZ to the PLC subnet (Enabled, High)"
    },
    {
     "id": "T1003.006",
     "color": "#bdbdbd",
     "comment": "DR-31 SIEM: event 4662 with replication rights by an account that is not a domain controller. Disabled since the March 2027 log migration broke the field extraction."
    },
    {
     "id": "T1098.005",
     "color": "#bdbdbd",
     "comment": "DR-44 Entra: security info registered within 24 hours of a password reset or change on the same account. Testing (logs only, no alert) since 2027-04-01."
    },
    {
     "id": "T1550.002",
     "color": "#bdbdbd",
     "comment": "DR-33 SIEM: logon type 9 with logon process seclogo. Testing (logs only, no alert)."
    },
    {
     "id": "T1685.005",
     "color": "#bdbdbd",
     "comment": "DR-08 SIEM: Security log cleared (event 1102). Disabled."
    }
   ]
  },
  {
   "name": "BRASS LANTERN (MFG-ISAC 518)",
   "description": "Techniques reported by MFG-ISAC event 518 (fictional actor).",
   "gradient": {
    "min": 0,
    "max": 1,
    "colors": [
     "#ffffff",
     "#ef6c00"
    ]
   },
   "legend": [
    {
     "label": "1 = reported",
     "color": "#ef6c00"
    }
   ],
   "techniques": [
    {
     "id": "T1133",
     "score": 1,
     "comment": "MFG-ISAC 518"
    },
    {
     "id": "T1078",
     "score": 1,
     "comment": "MFG-ISAC 518"
    },
    {
     "id": "T1199",
     "score": 1,
     "comment": "MFG-ISAC 518"
    },
    {
     "id": "T1003.001",
     "score": 1,
     "comment": "MFG-ISAC 518"
    },
    {
     "id": "T1550.002",
     "score": 1,
     "comment": "MFG-ISAC 518"
    },
    {
     "id": "T1003.006",
     "score": 1,
     "comment": "MFG-ISAC 518"
    },
    {
     "id": "T1053.005",
     "score": 1,
     "comment": "MFG-ISAC 518"
    },
    {
     "id": "T1572",
     "score": 1,
     "comment": "MFG-ISAC 518"
    },
    {
     "id": "T1039",
     "score": 1,
     "comment": "MFG-ISAC 518"
    },
    {
     "id": "T1560.001",
     "score": 1,
     "comment": "MFG-ISAC 518"
    },
    {
     "id": "T1567.002",
     "score": 1,
     "comment": "MFG-ISAC 518"
    },
    {
     "id": "T1021.001",
     "score": 1,
     "comment": "MFG-ISAC 518"
    },
    {
     "id": "T1070.004",
     "score": 1,
     "comment": "MFG-ISAC 518"
    }
   ]
  },
  {
   "name": "INC-2027-0419-01 (your mapping)",
   "description": "Score 3 = decisive step, 2 = important, 1 = supporting. Comment = evidence.",
   "gradient": {
    "min": 0,
    "max": 3,
    "colors": [
     "#ffffff",
     "#ffb74d",
     "#c62828"
    ]
   },
   "legend": [
    {
     "label": "3 = decisive step",
     "color": "#c62828"
    },
    {
     "label": "1 = supporting",
     "color": "#ffb74d"
    }
   ],
   "techniques": []
  }
 ]
});
