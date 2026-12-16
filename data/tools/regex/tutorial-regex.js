SOC_TOOLS.registerData('regex', 'tutorial-regex', {
  title: 'Tutorial: patterns for log lines',
  brief: '<p>The test string is a short mix of Kestrel log lines. Work through the exercises in order. After each change, read the match count, the highlights, the <strong>Explanation</strong> tab and the <strong>Warnings</strong> tab.</p>' +
    '<ol><li>Press the <strong>Literal</strong> pattern. It finds the word <code>Failed</code>. Turn the <code>i</code> flag on and off and watch the count.</li>' +
    '<li>Press <strong>IP, careless</strong>. Read the warning about the unescaped dot, then find the line where it matches something that is not an IP address. Fix it with <code>\\.</code>.</li>' +
    '<li>Press <strong>User, greedy</strong>. Why does the match run past the closing quote? Fix it two ways: a lazy <code>.*?</code>, and <code>[^"]*</code>.</li>' +
    '<li>Write a pattern with two capture groups that pulls the user name and the source IP out of each <code>Failed password</code> line. The Groups columns should show only those two values.</li>' +
    '<li>Write a pattern that matches the hash on the EDR line but not the 32-character run inside it. Hint: word boundaries.</li></ol>',
  texts: [
    { label: 'Mixed Kestrel log lines', text: [
      'Jan 13 08:01:44 KST-WEB-01 sshd[2211]: Failed password for invalid user admin from 198.51.100.66 port 51122 ssh2',
      'Jan 13 08:01:47 KST-WEB-01 sshd[2211]: Failed password for root from 198.51.100.66 port 51130 ssh2',
      'Jan 13 08:02:03 KST-WEB-01 sshd[2240]: Accepted publickey for deploy from 10.20.3.15 port 40022 ssh2',
      'Jan 13 08:02:10 KST-WEB-01 sshd[2251]: failed password for jsmith from 10.10.40.27 port 53310 ssh2',
      '2027-01-13T08:03:11Z proxy user="dlang" src="10.10.20.15" url="https://portal.kestrelmfg.example/login" action="allowed"',
      '2027-01-13T08:03:19Z proxy user="mreyes" src="10.10.20.41" url="https://vendor-payments.example/inv" action="blocked"',
      '2027-01-13T08:04:00Z edr host=KST-FIN-WS-014 sha256=9f2a6c1e0b7d48a3c5e61f2b9d0a7c3e4f5b6a7d8c9e0f1a2b3c4d5e6f708192 file=upd.dll',
      'Build 10.20.3.150b deployed to KST-SPLUNK-01 (version string, not an address)'
    ].join('\n') }
  ],
  pattern: 'Failed',
  flags: 'g',
  patterns: [
    { label: 'Literal', pattern: 'Failed', flags: 'g', note: 'A plain word.' },
    { label: 'IP, careless', pattern: '\\d+.\\d+.\\d+.\\d+', flags: 'g', note: 'Looks like an IP pattern. Is it?' },
    { label: 'User, greedy', pattern: 'user=".*"', flags: 'g', note: 'Meant to capture the user field.' },
    { label: 'Hash, no boundaries', pattern: '[a-f0-9]{32}', flags: 'g', note: 'Meant to find MD5 hashes.' }
  ]
});
