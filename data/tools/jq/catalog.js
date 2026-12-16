SOC_TOOLS.registerCatalog('jq', [
  { id: 'tutorial-jq', title: 'Tutorial: from . to @csv', week: 0, summary: 'Navigate, select, reshape, sort, group and format five SIEM alerts, and learn to read jq errors.' },
  { id: 'w10-enrichment', title: 'Query enrichment.json', week: 10, summary: 'Confirm the two filters from Monday\'s lab and write your own on the enrichment results.' },
  { id: 'w10-edr-alerts', title: 'Walk the PB-07 alerts with jq', week: 10, summary: 'Check a paper playbook walkthrough branch by branch on the 12 EDR alerts, including string-versus-number traps.' },
  { id: 'w11-trivy', title: 'Query a Trivy image report', week: 11, summary: 'Count fixable HIGH and CRITICAL vulnerabilities and find the ones with no fix in trivy image --format json output for the portal API image.' },
  { id: 'w10-enrich-run', title: 'Debug the enrichment run log', week: 10, summary: 'JSON Lines input: per-line filters, then slurp to count status codes and find each indicator\'s last result.' }
]);
