SOC_TOOLS.registerData('jq', 'w10-edr-alerts', {
  "title": "Week 10: walk the PB-07 alerts with jq",
  "brief": "<p>Wednesday's lab walks 12 EDR alerts through playbook KST-PB-07 by hand. This is the same data as <code>edr-alerts-2027-03-17.json</code>. Use jq to check your paper walkthrough, one branch at a time. Watch the data types: <code>mal</code> is a string here (\"52\", \"LOOKUP_FAILED\"), so compare it with <code>\"0\"</code> or convert it with <code>tonumber</code> inside a <code>select</code> that skips LOOKUP_FAILED.</p><ol><li>Keys with spaces need quotes: <code>.[\"Command line\"]</code> or <code>.\"Command line\"</code>.</li><li>Branch A: list the alerts whose Signer is one of the two allowlisted signers and whose mal is \"0\".</li><li>Branch B: list the alerts whose mal is 10 or more, with the host. Then split them into workstations (Host contains -WS- or starts with KST-LT-) and other hosts with <code>test()</code>.</li><li>Dedupe: group the alerts by Host and the hash prefix and find the group with more than one alert.</li><li>Read every command line of an alert that branch A would close. Would you close it?</li></ol>",
  "input": "[\n  {\n    \"Alert\": \"KST-EDR-10301\",\n    \"Time\": \"08:02\",\n    \"Host\": \"KST-FIN-WS-014\",\n    \"User\": \"dlang\",\n    \"File\": \"invoice_0315.pdf.js\",\n    \"SHA256 (first 8)\": \"3f8749da\",\n    \"Signer\": \"(unsigned)\",\n    \"mal\": \"52\",\n    \"Command line\": \"wscript.exe C:\\\\Users\\\\dlang\\\\Downloads\\\\invoice_0315.pdf.js\"\n  },\n  {\n    \"Alert\": \"KST-EDR-10302\",\n    \"Time\": \"08:05\",\n    \"Host\": \"KST-FS-01\",\n    \"User\": \"svc_backup\",\n    \"File\": \"svchelper.dll\",\n    \"SHA256 (first 8)\": \"189337c8\",\n    \"Signer\": \"(unsigned)\",\n    \"mal\": \"38\",\n    \"Command line\": \"rundll32.exe C:\\\\ProgramData\\\\svchelper.dll,Start\"\n  },\n  {\n    \"Alert\": \"KST-EDR-10303\",\n    \"Time\": \"08:11\",\n    \"Host\": \"KST-ENG-WS-003\",\n    \"User\": \"rhughes\",\n    \"File\": \"rundll32.exe\",\n    \"SHA256 (first 8)\": \"695c55e1\",\n    \"Signer\": \"Microsoft Windows\",\n    \"mal\": \"0\",\n    \"Command line\": \"rundll32.exe C:\\\\Users\\\\rhughes\\\\AppData\\\\Local\\\\Temp\\\\kb5031.dll,Start\"\n  },\n  {\n    \"Alert\": \"KST-EDR-10304\",\n    \"Time\": \"08:20\",\n    \"Host\": \"KST-LT-0388\",\n    \"User\": \"tgarcia\",\n    \"File\": \"PDFConvertSetup.exe\",\n    \"SHA256 (first 8)\": \"bdbe72c7\",\n    \"Signer\": \"(unsigned)\",\n    \"mal\": \"3\",\n    \"Command line\": \"PDFConvertSetup.exe /S\"\n  },\n  {\n    \"Alert\": \"KST-EDR-10305\",\n    \"Time\": \"08:24\",\n    \"Host\": \"KST-FIN-WS-014\",\n    \"User\": \"dlang\",\n    \"File\": \"invoice_0315.pdf.js\",\n    \"SHA256 (first 8)\": \"3f8749da\",\n    \"Signer\": \"(unsigned)\",\n    \"mal\": \"52\",\n    \"Command line\": \"wscript.exe C:\\\\Users\\\\dlang\\\\Desktop\\\\invoice_0315.pdf.js\"\n  },\n  {\n    \"Alert\": \"KST-EDR-10306\",\n    \"Time\": \"08:40\",\n    \"Host\": \"KST-HR-WS-002\",\n    \"User\": \"swilson\",\n    \"File\": \"payroll_macro_tool.exe\",\n    \"SHA256 (first 8)\": \"ee708232\",\n    \"Signer\": \"(unsigned)\",\n    \"mal\": \"0\",\n    \"Command line\": \"payroll_macro_tool.exe\"\n  },\n  {\n    \"Alert\": \"KST-EDR-10307\",\n    \"Time\": \"09:02\",\n    \"Host\": \"KST-OT-JMP-01\",\n    \"User\": \"adm_jsmith\",\n    \"File\": \"plcscan.exe\",\n    \"SHA256 (first 8)\": \"6b26d8d1\",\n    \"Signer\": \"(unsigned)\",\n    \"mal\": \"17\",\n    \"Command line\": \"plcscan.exe -r 10.50.10.0/24\"\n  },\n  {\n    \"Alert\": \"KST-EDR-10308\",\n    \"Time\": \"09:15\",\n    \"Host\": \"KST-PUR-WS-004\",\n    \"User\": \"mreyes\",\n    \"File\": \"quote_viewer.exe\",\n    \"SHA256 (first 8)\": \"9370fb1b\",\n    \"Signer\": \"(unsigned)\",\n    \"mal\": \"LOOKUP_FAILED\",\n    \"Command line\": \"quote_viewer.exe\"\n  },\n  {\n    \"Alert\": \"KST-EDR-10309\",\n    \"Time\": \"09:30\",\n    \"Host\": \"KST-IT-WS-002\",\n    \"User\": \"jsmith\",\n    \"File\": \"kst-inventory.exe\",\n    \"SHA256 (first 8)\": \"0e32e47a\",\n    \"Signer\": \"Kestrel Manufacturing Code Signing\",\n    \"mal\": \"0\",\n    \"Command line\": \"kst-inventory.exe --scan\"\n  },\n  {\n    \"Alert\": \"KST-EDR-10310\",\n    \"Time\": \"09:48\",\n    \"Host\": \"KST-LT-0517\",\n    \"User\": \"cmoore\",\n    \"File\": \"chrome_update.exe\",\n    \"SHA256 (first 8)\": \"2efa9071\",\n    \"Signer\": \"(unsigned)\",\n    \"mal\": \"12\",\n    \"Command line\": \"chrome_update.exe\"\n  },\n  {\n    \"Alert\": \"KST-EDR-10311\",\n    \"Time\": \"10:05\",\n    \"Host\": \"KST-ENG-WS-003\",\n    \"User\": \"rhughes\",\n    \"File\": \"cadviewer_patch.exe\",\n    \"SHA256 (first 8)\": \"f180aa59\",\n    \"Signer\": \"(unsigned)\",\n    \"mal\": \"9\",\n    \"Command line\": \"cadviewer_patch.exe\"\n  },\n  {\n    \"Alert\": \"KST-EDR-10312\",\n    \"Time\": \"10:20\",\n    \"Host\": \"KST-SQL-01\",\n    \"User\": \"svc_sql\",\n    \"File\": \"sqlhelper.exe\",\n    \"SHA256 (first 8)\": \"e8f8204a\",\n    \"Signer\": \"(unsigned)\",\n    \"mal\": \"10\",\n    \"Command line\": \"sqlhelper.exe -install\"\n  }\n]",
  "filter": ".[] | {Alert, Host, mal}",
  "options": {
    "raw": false,
    "compact": true,
    "slurp": false
  },
  "examples": [
    {
      "label": "One line per alert",
      "filter": ".[] | \"\\(.Alert)  \\(.Host)  mal=\\(.mal)\"",
      "options": {
        "raw": true
      }
    },
    {
      "label": "Signed alerts",
      "filter": ".[] | select(.Signer != \"(unsigned)\") | {Alert, Signer, mal}",
      "options": {
        "compact": true
      }
    },
    {
      "label": "Hosts, unique",
      "filter": "map(.Host) | unique"
    },
    {
      "label": "Count per host",
      "filter": "group_by(.Host) | map({host: .[0].Host, alerts: length})",
      "options": {
        "compact": true
      }
    }
  ]
});
