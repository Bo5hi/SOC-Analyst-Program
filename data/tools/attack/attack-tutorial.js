SOC_TOOLS.registerData('attack', 'attack-tutorial', {
  title: 'Tutorial: your first layers',
  summary: 'Learn the Navigator: search, select, score, color, comment, filter, compare and export.',
  week: 1,
  intro: 'Two small example layers are loaded, one per tab. "Example intrusion" is a made-up ransomware intrusion scored by how much damage each step did (1 to 3). "Example EDR rules" scores the techniques an EDR rule set alerts on.\n\nTry this: (1) In Layer Controls, open layer settings and tick show IDs. (2) In Selection Controls, open search & multiselect, type T1059 and select PowerShell. (3) In Technique Controls, set scoring to 3 and add a comment, then pick a background color and see that a color overrides the gradient. Hover the cell to read it back. (4) Click the side bar of Phishing to expand its sub-techniques. (5) Use filters to show only Linux and notice which techniques disappear. (6) Open a new tab, expand Create Layer from Other Layers, choose the domain and use score expression a > 0 and b > 0: that is what the EDR would have caught. a > 0 and b == 0 lists the blind spots. (7) Sort Numerically Descending and open the legend. Reload the scenario layers (button above the Navigator) puts everything back.',
  layers: [
    {
      name: 'Example intrusion',
      description: 'A made-up ransomware intrusion. Score = how much each step mattered (1 low, 3 high).',
      gradient: { min: 1, max: 3, colors: ['#fff3c4', '#ffb74d', '#e65100'] },
      legend: [{ label: '1 supporting step', color: '#fff3c4' }, { label: '3 decisive step', color: '#e65100' }],
      techniques: [
        { id: 'T1566.001', score: 3, comment: 'Invoice-themed attachment opened by a buyer' },
        { id: 'T1204.002', score: 2, comment: 'User enabled macros' },
        { id: 'T1059.001', score: 2, comment: 'PowerShell downloaded the loader' },
        { id: 'T1003.001', score: 3, comment: 'LSASS dumped for a domain admin password' },
        { id: 'T1021.002', score: 2, comment: 'Admin shares used to push the encryptor' },
        { id: 'T1490', score: 1, comment: 'Shadow copies deleted' },
        { id: 'T1486', score: 3, comment: 'File servers encrypted' }
      ]
    },
    {
      name: 'Example EDR rules',
      description: 'Techniques a sample EDR rule set alerts on.',
      gradient: { min: 0, max: 1, colors: ['#ffffff', '#a5d6a7', '#2e7d32'] },
      legend: [{ label: 'EDR rule enabled', color: '#2e7d32' }],
      techniques: [
        { id: 'T1059.001', score: 1, comment: 'Encoded PowerShell' },
        { id: 'T1003.001', score: 1, comment: 'LSASS handle from an unsigned process' },
        { id: 'T1486', score: 1, comment: 'Mass file rename and encryption' },
        { id: 'T1547.001', score: 1, comment: 'New Run key by a script host' }
      ]
    }
  ]
});
