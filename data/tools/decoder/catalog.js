SOC_TOOLS.registerCatalog('decoder', [
  { id: 'tutorial-decoder', title: 'Tutorial: your first recipes', week: 0, summary: 'Seven short samples (Base64, hex, double URL encoding, ROT13, XOR, defanged IOCs, hashing) and the Magic operation.' },
  { id: 'w01-encoded-ps', title: 'The encoded PowerShell in KST-1002', week: 1, summary: 'Decode a PowerShell -enc command line, then a gzip-compressed second stage and a deflate variant.' },
  { id: 'w06-obfuscated', title: 'Obfuscated strings from the phishing labs', week: 6, summary: 'Encoded subjects, URL fragments, punycode, open redirects, VBA Chr() codes, HTML smuggling and FLOSS strings.' },
  { id: 'w10-ioc-cleanup', title: 'Clean IOC list from PUMPKIN WIRE', week: 10, summary: 'Refang, extract, normalize and deduplicate the IOCs in an ISAC flash report, then defang for the hand-off.' },
  { id: 'w10-queue-evidence', title: 'Evidence from the automation queue', week: 10, summary: 'Decode a base64 HTML mail body with hidden text aimed at an AI assistant, and check an AI summary\'s indicators against the raw EDR alert.' }
]);
