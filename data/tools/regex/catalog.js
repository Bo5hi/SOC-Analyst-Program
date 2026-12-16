SOC_TOOLS.registerCatalog('regex', [
  { id: 'tutorial-regex', title: 'Tutorial: patterns for log lines', week: 0, summary: 'Literals and flags, the unescaped-dot trap, greedy versus lazy, capture groups and word boundaries on Kestrel log lines.' },
  { id: 'w10-pumpkin-wire', title: 'Test the candidate regexes on PUMPKIN WIRE', week: 10, summary: 'Run candidate hash and IPv4 patterns A to G on the ISAC flash report and see exactly what each one gets wrong.' },
  { id: 'w10-api-logs', title: 'Find secrets and status codes in API logs', week: 10, summary: 'Pull an exposed API key out of a proxy log and status codes and retry timings out of a JSON Lines run log.' }
]);
