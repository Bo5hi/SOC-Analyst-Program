SOC_TOOLS.registerData('jq', 'w10-enrichment', {
  "title": "Week 10: query enrichment.json",
  "brief": "<p>Monday's lab gives two jq filters to work out by hand and then confirm. This is the confirm step, plus practice building filters of your own on the same file.</p><ol><li>Work out the output of each lab filter on paper first. Then type it here. Note: in the lab text the filter is wrapped in single quotes for the shell; you can paste it with or without them, and a leading <code>jq -r</code> sets the Raw output option for you.</li><li>Write a filter that lists only the ioc values whose tags include \"c2\".</li><li>Write a filter that prints one CSV line per IP: ioc and score (use <code>@csv</code> with Raw output).</li><li>Group the indicators by type and count each group.</li></ol>",
  "input": "[\n  {\"ioc\": \"198.51.100.47\", \"type\": \"ip\", \"score\": 92, \"tags\": [\"c2\"]},\n  {\"ioc\": \"203.0.113.88\", \"type\": \"ip\", \"score\": 71, \"tags\": [\"phishing\"]},\n  {\"ioc\": \"192.0.2.15\", \"type\": \"ip\", \"score\": 12, \"tags\": []},\n  {\"ioc\": \"192.0.2.16\", \"type\": \"ip\", \"score\": 64, \"tags\": [\"staging\"]},\n  {\"ioc\": \"cdn-update.test\", \"type\": \"domain\", \"score\": 88, \"tags\": [\"malware\", \"c2\"]},\n  {\"ioc\": \"files.cdn-update.test\", \"type\": \"domain\", \"score\": 40, \"tags\": [\"malware\"]}\n]",
  "filter": ".[0]",
  "options": {
    "raw": false,
    "compact": false,
    "slurp": false
  },
  "examples": [
    {
      "label": "First element",
      "filter": ".[0]"
    },
    {
      "label": "Every ioc",
      "filter": ".[] | .ioc"
    },
    {
      "label": "Types, unique",
      "filter": "map(.type) | unique"
    },
    {
      "label": "Has tags?",
      "filter": ".[] | {ioc, tagged: (.tags | length > 0)}",
      "options": {
        "compact": true
      }
    }
  ]
});
