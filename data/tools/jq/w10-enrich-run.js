SOC_TOOLS.registerData('jq', 'w10-enrich-run', {
  "title": "Week 10: debug the enrichment run log",
  "brief": "<p>Tuesday's <code>kst-enrich-run.jsonl</code> holds one JSON object per line, one per API request. jq reads each line as a separate input, so a filter runs once per line. Turn on <strong>Slurp (-s)</strong> to read every line into one array when you need to count or group across lines.</p><ol><li>Without slurp: print seq and status for every request.</li><li>Without slurp: print only the requests that got 429, with their retry_after.</li><li>With slurp: count the requests per status code (group_by, then map to {status, count}).</li><li>With slurp: for each indicator, find the last status it received. Hint: the indicator is the last part of <code>.req</code> after the final <code>/</code>; <code>split(\"/\")</code> and <code>last</code> get it.</li><li>With slurp: list the successful reputation lookups (paths /ip/, /domain/, /file/ with status 200) sorted by score, highest first.</li></ol>",
  "input": "{\"seq\":1,\"ts\":\"2027-03-16T14:00:02Z\",\"req\":\"GET /v1/ip/198.51.100.47\",\"status\":200,\"body\":{\"score\":92,\"verdict\":\"malicious\"}}\n{\"seq\":2,\"ts\":\"2027-03-16T14:00:03Z\",\"req\":\"GET /v1/ip/203.0.113.88\",\"status\":200,\"body\":{\"score\":71,\"verdict\":\"malicious\"}}\n{\"seq\":3,\"ts\":\"2027-03-16T14:00:05Z\",\"req\":\"GET /v1/ip/203.0.113.89\",\"status\":200,\"body\":{\"score\":35,\"verdict\":\"suspicious\"}}\n{\"seq\":4,\"ts\":\"2027-03-16T14:00:06Z\",\"req\":\"GET /v1/ip/192.0.2.15\",\"status\":200,\"body\":{\"score\":12,\"verdict\":\"low\"}}\n{\"seq\":5,\"ts\":\"2027-03-16T14:00:08Z\",\"req\":\"GET /v1/ip/192.0.2.16\",\"status\":429,\"retry_after\":52,\"body\":{\"error\":\"rate limit exceeded\"}}\n{\"seq\":6,\"ts\":\"2027-03-16T14:01:00Z\",\"req\":\"GET /v1/ip/192.0.2.16\",\"status\":200,\"body\":{\"score\":64,\"verdict\":\"suspicious\"}}\n{\"seq\":7,\"ts\":\"2027-03-16T14:01:01Z\",\"req\":\"GET /v1/domain/cdn-update.test\",\"status\":200,\"body\":{\"score\":88,\"verdict\":\"malicious\"}}\n{\"seq\":8,\"ts\":\"2027-03-16T14:01:02Z\",\"req\":\"GET /v1/domain/login.vendor-payments.example\",\"status\":200,\"body\":{\"score\":95,\"verdict\":\"malicious\"}}\n{\"seq\":9,\"ts\":\"2027-03-16T14:01:03Z\",\"req\":\"GET /v1/file/3f8749daf6281794d5eba15bbbd12af0fa4ad8264799124aa876121a270f619f\",\"status\":200,\"body\":{\"score\":90,\"verdict\":\"malicious\"}}\n{\"seq\":10,\"ts\":\"2027-03-16T14:01:04Z\",\"req\":\"GET /v1/file/189337c837a5a8b6094435fabc418e4e91d81f0e812e9fc59365ae020503a55a\",\"status\":429,\"retry_after\":56,\"body\":{\"error\":\"rate limit exceeded\"}}\n{\"seq\":11,\"ts\":\"2027-03-16T14:02:00Z\",\"req\":\"GET /v1/file/189337c837a5a8b6094435fabc418e4e91d81f0e812e9fc59365ae020503a55a\",\"status\":404,\"body\":{\"error\":\"not found\"}}\n{\"seq\":12,\"ts\":\"2027-03-16T14:02:01Z\",\"req\":\"GET /v1/pdns/login.vendor-payments.example\",\"status\":403,\"body\":{\"error\":\"your plan does not include this endpoint\"}}\n{\"seq\":13,\"ts\":\"2027-03-16T14:02:02Z\",\"req\":\"GET /v1/whois/cdn-update.test\",\"status\":200,\"body\":{\"created\":\"2027-03-06\",\"registrar\":\"Example Registrar LLC\"}}\n{\"seq\":14,\"ts\":\"2027-03-16T14:02:03Z\",\"req\":\"GET /v1/whois/vendor-payments.example\",\"status\":200,\"body\":{\"created\":\"2026-11-02\",\"registrar\":\"Example Registrar LLC\"}}\n{\"seq\":15,\"ts\":\"2027-03-16T14:02:05Z\",\"req\":\"GET /v1/file/0b158d27cac7c83df70e60508f5c820cfe67308de23cff05bd8aaf7323c66442\",\"status\":429,\"retry_after\":55,\"body\":{\"error\":\"rate limit exceeded\"}}\n{\"seq\":16,\"ts\":\"2027-03-16T14:03:00Z\",\"req\":\"GET /v1/file/0b158d27cac7c83df70e60508f5c820cfe67308de23cff05bd8aaf7323c66442\",\"status\":429,\"retry_after\":60,\"body\":{\"error\":\"rate limit exceeded\"}}",
  "filter": "{seq, status}",
  "options": {
    "raw": false,
    "compact": true,
    "slurp": false
  },
  "examples": [
    {
      "label": "seq and status",
      "filter": "{seq, status}",
      "options": {
        "compact": true,
        "slurp": false
      }
    },
    {
      "label": "Request path only",
      "filter": ".req",
      "options": {
        "raw": true,
        "slurp": false
      }
    },
    {
      "label": "Slurp: how many lines",
      "filter": "length",
      "options": {
        "slurp": true
      }
    },
    {
      "label": "Slurp: status values",
      "filter": "map(.status)",
      "options": {
        "slurp": true,
        "compact": true
      }
    }
  ]
});
