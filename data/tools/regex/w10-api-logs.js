SOC_TOOLS.registerData('regex', 'w10-api-logs', {
  "title": "Week 10: find secrets and status codes in API logs",
  "brief": "<p>Tuesday's enrichment lab gave you a run log (JSON Lines) and a web proxy excerpt. Use regex to pull out what matters without reading every line.</p><ol><li>On the proxy excerpt, write a pattern that finds an API key passed in a URL query string (<code>apikey=</code> followed by hex). Use a capture group so the Groups table shows only the key.</li><li>Extend it to report the source host on the same line. Try <code>.*</code> first and see what the greedy warning says, then use <code>\\S+</code> or a lazy quantifier.</li><li>On the run log, capture the <code>seq</code> and <code>status</code> of every request with a status of 429. Then of every 4xx.</li><li>Capture each <code>retry_after</code> value together with its timestamp.</li></ol>",
  "texts": [
    {
      "label": "Proxy excerpt (section C)",
      "text": "time                  src_host       src_ip       user    method url                                                                                   status\n2027-03-16T13:48:12Z  KST-IT-WS-008  10.10.40.18  mchen   GET    https://api.threatrep.test/v1/ip/198.51.100.47                                        401\n2027-03-16T13:48:55Z  KST-IT-WS-008  10.10.40.18  mchen   GET    https://api.threatrep.test/v1/ip/198.51.100.47                                        200\n2027-03-16T13:55:31Z  KST-IT-WS-002  10.10.40.12  jsmith  GET    https://api.threatrep.test/v1/ip/203.0.113.88                                         401\n2027-03-16T13:56:02Z  KST-IT-WS-002  10.10.40.12  jsmith  GET    https://api.threatrep.test/v1/ip/203.0.113.88?apikey=5be1c0d29a7f4e3b8c6d1a2f9e0b7c44  200"
    },
    {
      "label": "kst-enrich-run.jsonl (section A)",
      "text": "{\"seq\":1,\"ts\":\"2027-03-16T14:00:02Z\",\"req\":\"GET /v1/ip/198.51.100.47\",\"status\":200,\"body\":{\"score\":92,\"verdict\":\"malicious\"}}\n{\"seq\":2,\"ts\":\"2027-03-16T14:00:03Z\",\"req\":\"GET /v1/ip/203.0.113.88\",\"status\":200,\"body\":{\"score\":71,\"verdict\":\"malicious\"}}\n{\"seq\":3,\"ts\":\"2027-03-16T14:00:05Z\",\"req\":\"GET /v1/ip/203.0.113.89\",\"status\":200,\"body\":{\"score\":35,\"verdict\":\"suspicious\"}}\n{\"seq\":4,\"ts\":\"2027-03-16T14:00:06Z\",\"req\":\"GET /v1/ip/192.0.2.15\",\"status\":200,\"body\":{\"score\":12,\"verdict\":\"low\"}}\n{\"seq\":5,\"ts\":\"2027-03-16T14:00:08Z\",\"req\":\"GET /v1/ip/192.0.2.16\",\"status\":429,\"retry_after\":52,\"body\":{\"error\":\"rate limit exceeded\"}}\n{\"seq\":6,\"ts\":\"2027-03-16T14:01:00Z\",\"req\":\"GET /v1/ip/192.0.2.16\",\"status\":200,\"body\":{\"score\":64,\"verdict\":\"suspicious\"}}\n{\"seq\":7,\"ts\":\"2027-03-16T14:01:01Z\",\"req\":\"GET /v1/domain/cdn-update.test\",\"status\":200,\"body\":{\"score\":88,\"verdict\":\"malicious\"}}\n{\"seq\":8,\"ts\":\"2027-03-16T14:01:02Z\",\"req\":\"GET /v1/domain/login.vendor-payments.example\",\"status\":200,\"body\":{\"score\":95,\"verdict\":\"malicious\"}}\n{\"seq\":9,\"ts\":\"2027-03-16T14:01:03Z\",\"req\":\"GET /v1/file/3f8749daf6281794d5eba15bbbd12af0fa4ad8264799124aa876121a270f619f\",\"status\":200,\"body\":{\"score\":90,\"verdict\":\"malicious\"}}\n{\"seq\":10,\"ts\":\"2027-03-16T14:01:04Z\",\"req\":\"GET /v1/file/189337c837a5a8b6094435fabc418e4e91d81f0e812e9fc59365ae020503a55a\",\"status\":429,\"retry_after\":56,\"body\":{\"error\":\"rate limit exceeded\"}}\n{\"seq\":11,\"ts\":\"2027-03-16T14:02:00Z\",\"req\":\"GET /v1/file/189337c837a5a8b6094435fabc418e4e91d81f0e812e9fc59365ae020503a55a\",\"status\":404,\"body\":{\"error\":\"not found\"}}\n{\"seq\":12,\"ts\":\"2027-03-16T14:02:01Z\",\"req\":\"GET /v1/pdns/login.vendor-payments.example\",\"status\":403,\"body\":{\"error\":\"your plan does not include this endpoint\"}}\n{\"seq\":13,\"ts\":\"2027-03-16T14:02:02Z\",\"req\":\"GET /v1/whois/cdn-update.test\",\"status\":200,\"body\":{\"created\":\"2027-03-06\",\"registrar\":\"Example Registrar LLC\"}}\n{\"seq\":14,\"ts\":\"2027-03-16T14:02:03Z\",\"req\":\"GET /v1/whois/vendor-payments.example\",\"status\":200,\"body\":{\"created\":\"2026-11-02\",\"registrar\":\"Example Registrar LLC\"}}\n{\"seq\":15,\"ts\":\"2027-03-16T14:02:05Z\",\"req\":\"GET /v1/file/0b158d27cac7c83df70e60508f5c820cfe67308de23cff05bd8aaf7323c66442\",\"status\":429,\"retry_after\":55,\"body\":{\"error\":\"rate limit exceeded\"}}\n{\"seq\":16,\"ts\":\"2027-03-16T14:03:00Z\",\"req\":\"GET /v1/file/0b158d27cac7c83df70e60508f5c820cfe67308de23cff05bd8aaf7323c66442\",\"status\":429,\"retry_after\":60,\"body\":{\"error\":\"rate limit exceeded\"}}"
    }
  ],
  "pattern": "apikey=",
  "flags": "g",
  "patterns": [
    {
      "label": "Starter: status field",
      "pattern": "\"status\":(\\d{3})",
      "flags": "g",
      "note": "Captures every status code in the run log."
    },
    {
      "label": "Starter: hostnames",
      "pattern": "\\bKST-[A-Z]+-WS-\\d{3}\\b",
      "flags": "g",
      "note": "Kestrel workstation names."
    }
  ]
});
