SOC_TOOLS.registerData('regex', 'w10-pumpkin-wire', {
  "title": "Week 10: test the candidate regexes on PUMPKIN WIRE",
  "brief": "<p>The flash report from Monday's lab is loaded as the test string. Click each candidate pattern (A to G), read the match count and the highlights, and compare what each one gets right and wrong. Then write your own patterns for the IOC types in the lab.</p><ul><li>The lab runs the patterns with Python's <code>re.findall</code>, case-sensitive. These patterns behave the same in this tester (JavaScript flavor) with only the <code>g</code> flag on.</li><li>Watch the Warnings tab: it points out missing word boundaries, unescaped dots and octets that can exceed 255.</li><li>To test one line on its own, such as <code>member D: 198.51.100.300</code>, select the sample \"Single line\" from the Test string menu.</li></ul>",
  "texts": [
    {
      "label": "pumpkin-wire-flash.txt",
      "text": "==== PASTED FROM TCM-ISAC FLASH 2027-031 (PDF copy, formatting lost) ====\nTLP:AMBER   Issued 2027-03-15 06:40 UTC\nCampaign: PUMPKIN WIRE (invoice fraud + loader), targeting manufacturers in MO/KS\n\n1. Delivery\nLures claim to be overdue invoices. Links point to\nhxxps://login[.]vendor-payments[.]example/portal/invoice.php and the\nreply-to is billing[@]vendor-payments[.]example. Mail was relayed through\nsmtp(.)invoicing-portal(.)example [203.0.113.89].\n\n2. Payload\ninvoice_0315.pdf.js  SHA256 3f8749daf6281794d5eba15bbbd12af0fa4ad8264799124aa876121a270f619f\n                     SHA1   661b65919033d3ed8584008863b3745293259870\n                     MD5    a8ae4b39b7f011234fa54bae6043fbe6\nThe .js downloads a second stage from hxxp://cdn-update[.]test/kb/KB5031.msi\n(SHA256 0b158d27cac7c83df70e60508f5c820cfe67308de23cff05bd8aaf7323c66442),\nwhich drops svchelper.dll\n(SHA256 189337c837a5a8b6094435fabc418e4e91d81f0e812e9fc59365ae020503a55a).\n\n3. C2 / infrastructure (member submissions, NOT deduplicated)\n  member A: 198[.]51[.]100[.]47:8080        beacon every 300s\n  member B: 198.51.100.47                    same host\n  member C: 203.0.113.88                     hosts the payment portal\n  member C: 192.0.2.15, 192.0.2.16, 192.0.2.15    staging\n  member D: 198.51.100.300                   (typo, see correction)\n  member D correction: 198.51.100.30\n  member D: Cdn-Update.TEST and files.cdn-update.test\n  member E: loader hash as printed by their EDR:\n            3F8749DAF6281794D5EBA15BBBD12AF0FA4AD8264799124AA876121A270F619F\n  member E: loader version string v2.4.1 (not an IOC)\n\n==== KESTREL ANALYST NOTES (mchen, 2027-03-15 16:10 CDT) ====\nProxy shows 10.10.20.15 (KST-FIN-WS-014, dlang) fetched hxxp://cdn-update[.]test/kb/KB5031.msi\nat 2027-03-15 20:58 UTC. Our egress 203.0.113.5 appears in their portal logs.\nSame host also queried files.cdn-update.test. dlang reported the lure to\nphishing@kestrelmfg.example. Lookups from 10.10.20.15 to KST-DC-01 (10.20.1.10) are normal.\nTODO: block domains + IPs, sweep for hashes, enrich everything.\n"
    },
    {
      "label": "Single line: member D typo",
      "text": "  member D: 198.51.100.300                   (typo, see correction)"
    },
    {
      "label": "Single line: hash in upper case",
      "text": "            3F8749DAF6281794D5EBA15BBBD12AF0FA4AD8264799124AA876121A270F619F"
    }
  ],
  "pattern": "[a-f0-9]{32}",
  "flags": "g",
  "patterns": [
    {
      "label": "A",
      "pattern": "[a-f0-9]{32}",
      "flags": "g",
      "note": "Candidate A"
    },
    {
      "label": "B",
      "pattern": "\\b[a-fA-F0-9]{32}\\b",
      "flags": "g",
      "note": "Candidate B"
    },
    {
      "label": "C",
      "pattern": "[0-9a-f]{64}",
      "flags": "g",
      "note": "Candidate C"
    },
    {
      "label": "D",
      "pattern": "\\b[A-Fa-f0-9]{64}\\b",
      "flags": "g",
      "note": "Candidate D"
    },
    {
      "label": "E",
      "pattern": "\\d+\\.\\d+\\.\\d+\\.\\d+",
      "flags": "g",
      "note": "Candidate E"
    },
    {
      "label": "F",
      "pattern": "\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b",
      "flags": "g",
      "note": "Candidate F"
    },
    {
      "label": "G",
      "pattern": "\\b(?:(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\.){3}(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\b",
      "flags": "g",
      "note": "Candidate G"
    }
  ]
});
