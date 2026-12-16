SOC_TOOLS.registerData('jq', 'tutorial-jq', {
  title: 'Tutorial: from . to @csv',
  brief: '<p>The input is a small array of Kestrel SIEM alerts. Type each filter below into the Filter box (or press the buttons), read the output, and change one thing at a time. The output updates as you type.</p>' +
    '<ol><li><code>.</code> prints the whole input. <code>.[0]</code> is the first alert, <code>.[0].host</code> its host.</li>' +
    '<li><code>.host</code> on its own fails: read the error and its explanation. Then try <code>.[] | .host</code> and <code>map(.host)</code>. What is the difference in the output?</li>' +
    '<li>Keep only high-severity alerts: <code>.[] | select(.severity == "high")</code>. Count them: wrap it in <code>[ ]</code> and add <code>| length</code>.</li>' +
    '<li>Build smaller objects: <code>.[] | {id, host, user: .user.name}</code>. Turn on Compact.</li>' +
    '<li>Sort by risk, highest first: <code>sort_by(.risk) | reverse | .[0].id</code>. Count alerts per host: <code>group_by(.host) | map({host: .[0].host, n: length})</code>.</li>' +
    '<li>Make a CSV for a ticket: <code>.[] | [.id, .host, .risk] | @csv</code> with Raw output on, then a sentence: <code>.[] | "\\(.id) on \\(.host) (risk \\(.risk))"</code>.</li>' +
    '<li>Find alerts whose command line mentions an encoded command, case-insensitive: <code>.[] | select(.cmdline | test("-enc"; "i")) | .id</code>. One alert has no cmdline; how does the filter cope? Try <code>(.cmdline // "")</code>.</li></ol>',
  input: JSON.stringify([
    { id: 'KST-T001', time: '2027-01-12T14:02:11Z', host: 'KST-FIN-WS-014', user: { name: 'dlang', dept: 'Finance' }, severity: 'high', risk: 88, tags: ['powershell', 'office'], cmdline: 'powershell.exe -nop -w hidden -Enc SQBFAFgA...' },
    { id: 'KST-T002', time: '2027-01-12T14:05:40Z', host: 'KST-PUR-WS-005', user: { name: 'mreyes', dept: 'Purchasing' }, severity: 'low', risk: 21, tags: ['browser'], cmdline: 'msedge.exe --single-argument https://vendor-payments.example/inv' },
    { id: 'KST-T003', time: '2027-01-12T14:09:02Z', host: 'KST-FIN-WS-014', user: { name: 'dlang', dept: 'Finance' }, severity: 'high', risk: 93, tags: ['network'], cmdline: null },
    { id: 'KST-T004', time: '2027-01-12T14:15:27Z', host: 'KST-ENG-WS-003', user: { name: 'anovak', dept: 'Engineering' }, severity: 'medium', risk: 57, tags: ['script', 'powershell'], cmdline: 'powershell.exe -ExecutionPolicy Bypass -File C:\\Tools\\cad-sync.ps1' },
    { id: 'KST-T005', time: '2027-01-12T14:21:50Z', host: 'KST-IT-WS-002', user: { name: 'adm_jsmith', dept: 'IT' }, severity: 'medium', risk: 44, tags: ['admin'], cmdline: 'cmd.exe /c whoami /groups' }
  ], null, 2),
  filter: '.',
  options: { raw: false, compact: false, slurp: false },
  examples: [
    { label: 'Whole input', filter: '.' },
    { label: 'First host', filter: '.[0].host' },
    { label: 'Every host', filter: '.[] | .host' },
    { label: 'High only', filter: '.[] | select(.severity == "high")' },
    { label: 'CSV', filter: '.[] | [.id, .host, .risk] | @csv', options: { raw: true } }
  ]
});
