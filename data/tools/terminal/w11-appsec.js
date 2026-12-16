SOC_TOOLS.registerData('terminal', 'w11-appsec', {
 "flavor": "bash",
 "hostname": "kst-vscan-01",
 "fqdn": "kst-vscan-01.corp.kestrelmfg.example",
 "ip": "10.20.5.40",
 "domain": "corp.kestrelmfg.example",
 "user": "analyst",
 "utcOffset": -300,
 "tzName": "CDT",
 "uname": {
  "release": "5.15.0-131-generic",
  "version": "#141-Ubuntu SMP Fri Feb 12 10:21:30 UTC 2027"
 },
 "sudo": {
  "rule": "(root) NOPASSWD: /usr/bin/nmap"
 },
 "defaults": {
  "owner": "root",
  "group": "root",
  "mtime": "2027-03-01 09:00"
 },
 "title": "KST-VSCAN-01: portal release review",
 "now": "2027-03-24 19:20:00",
 "cwd": "/home/analyst/portal-review",
 "brief": "<p>Wednesday 24 March. The portal team wants a release decision. Confirm ZAP's three High alerts with your own requests to the <strong>staging</strong> portal (<code>curl</code>), run <code>checkov</code> on the Terraform, and read the cached <code>trivy</code> image report. Start with <code>cat README.txt</code>.</p>",
 "motd": [
  "Welcome to Ubuntu 22.04.5 LTS (GNU/Linux 5.15.0-131-generic x86_64)",
  "",
  " KST-VSCAN-01  Vulnerability scanner  (Kestrel SOC)",
  " Application security tools: curl (staging only), checkov, trivy.",
  "",
  "Last login: Wed Mar 24 13:58:02 2027 from 10.10.40.21"
 ],
 "hints": [
  {
   "cmd": "cat README.txt",
   "note": "Files and programs"
  },
  {
   "cmd": "less zap-report-portal-stg.txt",
   "note": "The ZAP alerts"
  },
  {
   "cmd": "curl -s -o /dev/null -w \"%{http_code} %{size_download} %{time_total}\\n\" \"https://portal-stg.kestrelmfg.example/api/orders?id=1042\"",
   "note": "Baseline request: status, size, time"
  },
  {
   "cmd": "curl -s \"https://portal-stg.kestrelmfg.example/search?q=kst7731%3Cu%3Etest%3C%2Fu%3E\"",
   "note": "Does a marker come back as markup?"
  },
  {
   "cmd": "checkov -d infra/portal --quiet --compact",
   "note": "IaC scan, failed checks only"
  },
  {
   "cmd": "grep -n publicly_accessible infra/portal/*.tf",
   "note": "Find a setting in the Terraform"
  },
  {
   "cmd": "trivy image --severity HIGH,CRITICAL registry.kestrelmfg.example/portal/portal-api:2.4.1",
   "note": "Image vulnerabilities by severity"
  }
 ],
 "data": {
  "orders": {
   "1042": {
    "order_id": 1042,
    "customer": "TEST-CUST-07",
    "placed": "2027-03-02",
    "status": "shipped",
    "lines": [
     {
      "sku": "KP-2210-SS",
      "desc": "Centrifugal pump assembly, 2 in, stainless",
      "qty": 2,
      "unit_price": 1840
     }
    ],
    "total": 3680
   },
   "1043": {
    "order_id": 1043,
    "customer": "TEST-CUST-07",
    "placed": "2027-03-09",
    "status": "open",
    "lines": [
     {
      "sku": "KP-0415-CI",
      "desc": "Seal kit, cast iron housing",
      "qty": 6,
      "unit_price": 64.5
     }
    ],
    "total": 387
   }
  },
  "checks": [
   {
    "id": "CKV_AWS_24",
    "title": "Ensure no security groups allow ingress from 0.0.0.0:0 to port 22",
    "res": "aws_security_group.bastion",
    "st": "FAILED",
    "file": "/network.tf",
    "start": 16,
    "end": 37
   },
   {
    "id": "CKV_AWS_79",
    "title": "Ensure Instance Metadata Service Version 1 is not enabled",
    "res": "aws_instance.bastion",
    "st": "FAILED",
    "file": "/compute.tf",
    "start": 22,
    "end": 42
   },
   {
    "id": "CKV_AWS_8",
    "title": "Ensure all data stored in the Launch configuration or instance Elastic Blocks Store is securely encrypted",
    "res": "aws_instance.bastion",
    "st": "FAILED",
    "file": "/compute.tf",
    "start": 22,
    "end": 42
   },
   {
    "id": "CKV_AWS_16",
    "title": "Ensure all data stored in the RDS is securely encrypted at rest",
    "res": "aws_db_instance.reporting",
    "st": "FAILED",
    "file": "/database.tf",
    "start": 21,
    "end": 32
   },
   {
    "id": "CKV_AWS_17",
    "title": "Ensure all data stored in RDS is not publicly accessible",
    "res": "aws_db_instance.reporting",
    "st": "FAILED",
    "file": "/database.tf",
    "start": 21,
    "end": 32
   },
   {
    "id": "CKV_AWS_54",
    "title": "Ensure S3 bucket has block public policy enabled",
    "res": "aws_s3_bucket_public_access_block.erp_exports",
    "st": "FAILED",
    "file": "/storage.tf",
    "start": 19,
    "end": 25
   },
   {
    "id": "CKV_AWS_18",
    "title": "Ensure the S3 bucket has access logging enabled",
    "res": "aws_s3_bucket.erp_exports",
    "st": "FAILED",
    "file": "/storage.tf",
    "start": 14,
    "end": 17
   },
   {
    "id": "CKV_AWS_18",
    "title": "Ensure the S3 bucket has access logging enabled",
    "res": "aws_s3_bucket.portal_static",
    "st": "SKIPPED",
    "reason": "Public website assets, access logged by CloudFront",
    "file": "/storage.tf",
    "start": 8,
    "end": 12
   }
  ],
  "passed": {
   "network.tf": 9,
   "compute.tf": 8,
   "database.tf": 14,
   "storage.tf": 10
  },
  "trivyPath": "/home/analyst/portal-review/trivy-portal-api-2.4.1.json"
 },
 "fs": {
  "/etc/hostname": "kst-vscan-01\n",
  "/etc/os-release": "PRETTY_NAME=\"Ubuntu 22.04.5 LTS\"\nNAME=\"Ubuntu\"\nVERSION_ID=\"22.04\"\nVERSION=\"22.04.5 LTS (Jammy Jellyfish)\"\nID=ubuntu\nID_LIKE=debian\n",
  "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nsyslog:x:104:111::/home/syslog:/usr/sbin/nologin\n_gvm:x:120:127::/var/lib/gvm:/usr/sbin/nologin\nsvc_scan:x:1100:1100:Vulnerability scan service account,,,:/home/svc_scan:/usr/sbin/nologin\nanalyst:x:1000:1000:SOC analyst,,,:/home/analyst:/bin/bash\njsmith:x:1001:1001:Jordan Smith,,,:/home/jsmith:/bin/bash\n",
  "/etc/group": "root:x:0:\nadm:x:4:syslog,analyst\nsudo:x:27:jsmith\nsyslog:x:111:\n_gvm:x:127:\nsvc_scan:x:1100:\nanalyst:x:1000:\njsmith:x:1001:\n",
  "/etc/hosts": "127.0.0.1 localhost\n10.20.5.40 kst-vscan-01.corp.kestrelmfg.example kst-vscan-01\n",
  "/home/analyst/": {
   "owner": "analyst",
   "group": "analyst",
   "mode": "750"
  },
  "/home/svc_scan/": {
   "owner": "svc_scan",
   "group": "svc_scan",
   "mode": "700"
  },
  "/usr/local/bin/kst-scan-guard": {
   "size": 18312,
   "binary": true,
   "fileType": "ELF 64-bit LSB pie executable, x86-64, dynamically linked, stripped",
   "strings": [
    "kst-scan-guard",
    "SCAN-ROE-2027-03",
    "10.50.0.0/16"
   ]
  },
  "/home/analyst/portal-review/README.txt": {
   "owner": "analyst",
   "group": "analyst",
   "content": "Wednesday 2027-03-24: portal release review (staging only)\n\nFiles\n  zap-report-portal-stg.txt          ZAP alerts from the staging scan\n  infra/portal/*.tf                  Terraform for release 2.5\n  trivy-portal-api-2.4.1.json        trivy image --format json output (cached)\n\nPrograms\n  curl     manual tests against https://portal-stg.kestrelmfg.example (staging only)\n  checkov  IaC scanner:  checkov -d infra/portal --quiet --compact\n  trivy    cached image report:  trivy image registry.kestrelmfg.example/portal/portal-api:2.4.1\n\nManual test pattern (boolean pair, then a single quote):\n  curl -s -o /dev/null -w \"%{http_code} %{size_download} %{time_total}\\n\" \"URL\"\nEncode spaces as %20 and = as %3D, or let curl do it:\n  curl -s -G --data-urlencode \"id=1042 AND 1=1\" https://portal-stg.kestrelmfg.example/api/orders\nRepeat a timing test at least three times before you believe it.\n",
   "mtime": "2027-03-24 18:55:00"
  },
  "/home/analyst/portal-review/zap-report-portal-stg.txt": {
   "owner": "analyst",
   "group": "analyst",
   "content": "ZAP scan report: portal-stg.kestrelmfg.example   (staging, test data only)\nRun 2027-03-24 13:05 CDT by the portal team, authenticated as test customer TEST-CUST-07\nSpider + AJAX spider + active scan (default policy)\n\nSummary of alerts\nRisk           Alert                                                          Plugin   Instances\nHigh           SQL Injection                                                  40018    2\nHigh           Cross Site Scripting (Reflected)                               40012    1\nMedium         Content Security Policy (CSP) Header Not Set                   10038    14\nMedium         Missing Anti-clickjacking Header                               10020    14\nMedium         Absence of Anti-CSRF Tokens                                    10202    3\nLow            Cookie No HttpOnly Flag                                        10010    1\nLow            Cookie without SameSite Attribute                              10054    2\nLow            Strict-Transport-Security Header Not Set                       10035    22\nLow            Server Leaks Version Information via \"Server\" HTTP Response    10036    22\nLow            X-Content-Type-Options Header Missing                          10021    18\nInformational  Information Disclosure - Suspicious Comments                   10027    4\n\nAlert 1: SQL Injection    Risk: High   Confidence: Medium\n  URL: https://portal-stg.kestrelmfg.example/api/orders?id=1042   Parameter: id\n  Attack: 1042 AND 1=1 -- / 1042 AND 1=2 --\n  Other info: The page results were successfully manipulated using the boolean conditions.\n\nAlert 2: SQL Injection    Risk: High   Confidence: Low\n  URL: https://portal-stg.kestrelmfg.example/catalog?page=2       Parameter: page\n  Attack: 2 AND pg_sleep(5)\n  Other info: The query time is controllable using parameter value [2 AND pg_sleep(5)], which caused\n  the request to take [5,312] milliseconds, when the original unmodified query took [1,204] milliseconds.\n\nAlert 3: Cross Site Scripting (Reflected)    Risk: High   Confidence: Medium\n  URL: https://portal-stg.kestrelmfg.example/search?q=   Parameter: q\n\nAlso tested: POST /account/profile   Parameter: display_name   (no alert)\n\nConfirm each High alert yourself with curl before it goes in the release note.\n",
   "mtime": "2027-03-24 18:20:00"
  },
  "/home/analyst/portal-review/trivy-portal-api-2.4.1.json": {
   "owner": "analyst",
   "group": "analyst",
   "blob": "w11-appsec--trivy",
   "mtime": "2027-03-24 19:22:07"
  },
  "/home/analyst/portal-review/infra/portal/network.tf": {
   "owner": "analyst",
   "group": "analyst",
   "content": "# infra/portal/network.tf  (portal release 2.5 branch)\n\nresource \"aws_vpc\" \"portal\" {\n  cidr_block           = \"10.100.0.0/16\"\n  enable_dns_hostnames = true\n  tags = { Name = \"portal-vpc\", owner = \"portal-team\" }\n}\n\nresource \"aws_subnet\" \"public_a\" {\n  vpc_id                  = aws_vpc.portal.id\n  cidr_block              = \"10.100.1.0/24\"\n  availability_zone       = \"us-east-2a\"\n  map_public_ip_on_launch = false\n}\n\nresource \"aws_security_group\" \"bastion\" {\n  name        = \"portal-bastion\"\n  description = \"SSH to the bastion host\"\n  vpc_id      = aws_vpc.portal.id\n\n  ingress {\n    description = \"SSH from anywhere (temporary for vendor support)\"\n    from_port   = 22\n    to_port     = 22\n    protocol    = \"tcp\"\n    cidr_blocks = [\"0.0.0.0/0\"]\n  }\n\n  egress {\n    from_port   = 0\n    to_port     = 0\n    protocol    = \"-1\"\n    cidr_blocks = [\"0.0.0.0/0\"]\n  }\n\n  tags = { Name = \"portal-bastion\" }\n}\n\nresource \"aws_security_group\" \"web\" {\n  name   = \"portal-web\"\n  vpc_id = aws_vpc.portal.id\n\n  ingress {\n    from_port   = 443\n    to_port     = 443\n    protocol    = \"tcp\"\n    cidr_blocks = [\"0.0.0.0/0\"]\n  }\n}\n",
   "mtime": "2027-03-23 16:40:00"
  },
  "/home/analyst/portal-review/infra/portal/compute.tf": {
   "owner": "analyst",
   "group": "analyst",
   "content": "# infra/portal/compute.tf  (portal release 2.5 branch)\n\nresource \"aws_launch_template\" \"api\" {\n  name_prefix   = \"portal-api-\"\n  image_id      = \"ami-0a1b2c3d4e5f60718\"\n  instance_type = \"t3.medium\"\n\n  metadata_options {\n    http_tokens   = \"required\"\n    http_endpoint = \"enabled\"\n  }\n\n  block_device_mappings {\n    device_name = \"/dev/xvda\"\n    ebs {\n      volume_size = 30\n      encrypted   = true\n    }\n  }\n}\n\nresource \"aws_instance\" \"bastion\" {\n  ami                    = \"ami-0a1b2c3d4e5f60718\"\n  instance_type          = \"t3.micro\"\n  subnet_id              = aws_subnet.public_a.id\n  vpc_security_group_ids = [aws_security_group.bastion.id]\n\n  metadata_options {\n    http_tokens   = \"optional\"\n    http_endpoint = \"enabled\"\n  }\n\n  root_block_device {\n    volume_size = 20\n    encrypted   = false\n  }\n\n  tags = {\n    Name  = \"portal-bastion\"\n    owner = \"portal-team\"\n  }\n}\n",
   "mtime": "2027-03-23 16:40:00"
  },
  "/home/analyst/portal-review/infra/portal/database.tf": {
   "owner": "analyst",
   "group": "analyst",
   "content": "# infra/portal/database.tf  (portal release 2.5 branch)\n\nresource \"aws_db_subnet_group\" \"portal\" {\n  name       = \"portal-db\"\n  subnet_ids = [aws_subnet.public_a.id]\n}\n\nresource \"aws_db_instance\" \"orders\" {\n  identifier          = \"portal-orders\"\n  engine              = \"postgres\"\n  engine_version      = \"16.3\"\n  instance_class      = \"db.t4g.large\"\n  allocated_storage   = 200\n  storage_encrypted   = true\n  publicly_accessible = false\n  deletion_protection = true\n  db_subnet_group_name = aws_db_subnet_group.portal.name\n  tags = { owner = \"portal-team\", data-class = \"confidential\" }\n}\n\nresource \"aws_db_instance\" \"reporting\" {\n  # New in release 2.5: read-only copy for the finance reporting tool\n  identifier           = \"portal-reporting\"\n  engine               = \"postgres\"\n  engine_version       = \"16.3\"\n  instance_class       = \"db.t4g.medium\"\n  allocated_storage    = 100\n  publicly_accessible  = true\n  storage_encrypted    = false\n  db_subnet_group_name = aws_db_subnet_group.portal.name\n  tags = { owner = \"finance\", data-class = \"confidential\" }\n}\n",
   "mtime": "2027-03-23 16:40:00"
  },
  "/home/analyst/portal-review/infra/portal/storage.tf": {
   "owner": "analyst",
   "group": "analyst",
   "content": "# infra/portal/storage.tf  (portal release 2.5 branch)\n\nresource \"aws_s3_bucket\" \"portal_uploads\" {\n  bucket = \"kestrel-portal-uploads\"\n  tags   = { owner = \"portal-team\", data-class = \"confidential\" }\n}\n\nresource \"aws_s3_bucket\" \"portal_static\" {\n  #checkov:skip=CKV_AWS_18:Public website assets, access logged by CloudFront\n  bucket = \"kestrel-portal-static\"\n  tags   = { owner = \"portal-team\", data-class = \"public\" }\n}\n\nresource \"aws_s3_bucket\" \"erp_exports\" {\n  bucket = \"kestrel-erp-exports\"\n  tags   = { owner = \"finance\", data-class = \"confidential\" }\n}\n\nresource \"aws_s3_bucket_public_access_block\" \"erp_exports\" {\n  bucket                  = aws_s3_bucket.erp_exports.id\n  block_public_acls       = true\n  ignore_public_acls      = true\n  block_public_policy     = false\n  restrict_public_buckets = false\n}\n",
   "mtime": "2027-03-23 16:40:00"
  }
 },
 "writable": [
  "/home/analyst",
  "/tmp"
 ],
 "programs": {
  "curl": {
   "summary": "HTTP requests to the staging portal (portal-stg.kestrelmfg.example only)",
   "usage": "curl [-s] [-i|-I] [-o FILE] [-w FORMAT] [-G] [--data-urlencode K=V] [-d DATA] URL",
   "fn": function curlFn(args, ctx) {
  var D = ctx.data, silent = false, inc = false, head = false, method = 'GET', data = [], urlenc = [], get = false, outF = null, wfmt = null, url = null, verbose = false;
  for (var i = 0; i < args.length; i++) {
    var a = args[i];
    if (a === '-s' || a === '--silent' || a === '-S' || a === '-sS' || a === '-k' || a === '--insecure' || a === '-L' || a === '-sk' || a === '-ks' || a === '-sL') { if (/s/.test(a)) silent = true; }
    else if (a === '-i' || a === '--include' || a === '-si' || a === '-is') { inc = true; if (/s/.test(a)) silent = true; }
    else if (a === '-I' || a === '--head' || a === '-sI') { head = true; method = 'HEAD'; }
    else if (a === '-v' || a === '--verbose') verbose = true;
    else if (a === '-X' || a === '--request') method = String(args[++i]).toUpperCase();
    else if (a === '-d' || a === '--data' || a === '--data-raw') { data.push(args[++i]); if (method === 'GET') method = 'POST'; }
    else if (a === '--data-urlencode') { urlenc.push(args[++i]); if (method === 'GET') method = 'POST'; }
    else if (a === '-G' || a === '--get') get = true;
    else if (a === '-o' || a === '--output') outF = args[++i];
    else if (a === '-w' || a === '--write-out') wfmt = args[++i];
    else if (a === '-H' || a === '--header' || a === '-b' || a === '--cookie' || a === '-A' || a === '--user-agent' || a === '-e' || a === '--referer' || a === '--max-time' || a === '-m') i++;
    else if (a.charAt(0) === '-') return { err: 'curl: option ' + a + ': is unknown\ncurl: try \'curl --help\' or \'curl --manual\' for more information', code: 2 };
    else url = a;
  }
  if (!url) return { err: 'curl: no URL specified!\ncurl: try \'curl --help\' or \'curl --manual\' for more information', code: 2 };
  if (/\s/.test(url)) return { err: 'curl: (3) URL using bad/illegal format or missing URL', code: 3 };
  var m = /^(https?):\/\/([^\/?#:]+)(?::\d+)?(\/[^?#]*)?(?:\?([^#]*))?/.exec(url);
  if (!m) return { err: 'curl: (3) URL using bad/illegal format or missing URL', code: 3 };
  var host = m[2].toLowerCase(), pathp = m[3] || '/', query = m[4] || '';
  if (host === 'portal.kestrelmfg.example') return { err: 'kst-test-proxy: production (portal.kestrelmfg.example) is out of scope for manual tests. Test the staging copy, portal-stg.kestrelmfg.example, with test data only.', code: 56 };
  if (host !== 'portal-stg.kestrelmfg.example') return { err: 'curl: (6) Could not resolve host: ' + m[2] + '\n(kst lab: only the staging portal portal-stg.kestrelmfg.example is reachable from this host)', code: 6 };
  function enc(s) { return encodeURIComponent(s).replace(/%20/g, '%20'); }
  var bodyParams = data.concat(urlenc.map(function (p) { var k = p.indexOf('='); return k < 0 ? enc(p) : p.slice(0, k) + '=' + enc(p.slice(k + 1)); })).join('&');
  if (get && bodyParams) { query = query ? query + '&' + bodyParams : bodyParams; bodyParams = ''; if (method === 'POST') method = 'GET'; }
  function dec(s) { try { return decodeURIComponent(String(s).replace(/\+/g, ' ')); } catch (e) { return s; } }
  function params(q) { var o = {}; String(q).split('&').forEach(function (kv) { if (!kv) return; var k = kv.indexOf('='); o[dec(k < 0 ? kv : kv.slice(0, k))] = k < 0 ? '' : dec(kv.slice(k + 1)); }); return o; }
  var P = params(query), B = params(bodyParams);
  var hash = 0, key = method + ' ' + pathp + '?' + query + '#' + bodyParams;
  for (var h = 0; h < key.length; h++) hash = (hash * 31 + key.charCodeAt(h)) % 100003;
  var jitter = (hash % 6) / 100;
  var st = 200, ctype = 'application/json', body = '', t = 0.17 + jitter;
  function esc(s) { return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;'); }
  if (pathp === '/api/orders' && method !== 'POST') {
    var id = P.id == null ? '' : String(P.id).trim().replace(/\s*--.*$/, '').trim();
    var q = (id.match(/'/g) || []).length;
    var mm;
    if (q % 2 === 1) { st = 500; body = '{"error":"database error"}'; }
    else if (/^\d+$/.test(id)) { if (D.orders[id]) body = JSON.stringify(D.orders[id]); else { st = 404; body = '{"error":"order not found"}'; } }
    else if ((mm = /^(\d+)\s+(AND|OR)\s+('?)(\w+)\3\s*=\s*('?)(\w+)\5$/i.exec(id))) {
      var cond = mm[4] === mm[6];
      if (/or/i.test(mm[2]) && cond) body = JSON.stringify({ orders: Object.keys(D.orders).map(function (k) { return D.orders[k]; }) });
      else if (cond && D.orders[mm[1]]) body = JSON.stringify(D.orders[mm[1]]);
      else { st = 404; body = '{"error":"order not found"}'; }
    }
    else { st = 500; body = '{"error":"database error"}'; }
  } else if (pathp === '/catalog' && method !== 'POST') {
    var pg = parseInt(P.page, 10); if (!pg || pg < 1) pg = 1;
    ctype = 'text/html; charset=utf-8';
    var items = [];
    for (var n = 0; n < 24; n++) { var sku = 'KP-' + (1000 + pg * 37 + n * 11) + '-' + ['SS', 'CI', 'BR', 'DU'][n % 4]; items.push('<li class="product"><a href="/catalog/item/' + sku + '"><span class="sku">' + sku + '</span> ' + ['Centrifugal pump assembly', 'Diaphragm pump head', 'Seal kit', 'Impeller, closed', 'Motor coupling', 'Gasket set'][n % 6] + ', ' + (1 + (n % 4)) + ' in</a><span class="price">$' + (60 + ((pg * 53 + n * 97) % 1900)) + '.00</span></li>'); }
    body = '<!doctype html><html><head><title>Catalog - page ' + pg + ' | Kestrel Portal (STAGING)</title></head><body><div class="banner">STAGING - test data only</div><h1>Product catalog</h1><ul class="catalog">' + items.join('') + '</ul><nav class="pager"><a href="/catalog?page=' + Math.max(1, pg - 1) + '">Previous</a> page ' + pg + ' <a href="/catalog?page=' + (pg + 1) + '">Next</a></nav></body></html>';
    t = 1.19 + jitter;
  } else if (pathp === '/search' && method !== 'POST') {
    ctype = 'text/html; charset=utf-8';
    var term = P.q == null ? '' : P.q;
    body = '<!doctype html><html><head><title>Search | Kestrel Portal (STAGING)</title></head><body><div class="banner">STAGING - test data only</div><form action="/search"><input name="q"></form><p>No results for <b>' + term + '</b></p></body></html>';
    t = 0.21 + jitter;
  } else if (pathp === '/account/profile') {
    ctype = 'text/html; charset=utf-8';
    var dn = method === 'POST' && B.display_name != null ? B.display_name : 'Test Customer 07';
    body = '<!doctype html><html><head><title>Profile | Kestrel Portal (STAGING)</title></head><body><div class="banner">STAGING - test data only</div><h1>Your profile</h1><p>Display name: <span class="name">' + esc(dn) + '</span></p>' + (method === 'POST' ? '<p class="ok">Profile saved.</p>' : '') + '</body></html>';
    t = 0.24 + jitter;
  } else if (pathp === '/' || pathp === '/index.html') {
    ctype = 'text/html; charset=utf-8';
    body = '<!doctype html><html><head><title>Kestrel Portal (STAGING)</title></head><body><div class="banner">STAGING - test data only</div><p>Signed in as TEST-CUST-07. <a href="/catalog?page=1">Catalog</a> | <a href="/search?q=">Search</a> | <a href="/api/orders?id=1042">Order 1042 (API)</a> | <a href="/account/profile">Profile</a></p></body></html>';
  } else { st = 404; ctype = 'text/html; charset=utf-8'; body = '<html><head><title>404 Not Found</title></head><body><center><h1>404 Not Found</h1></center><hr><center>nginx</center></body></html>'; }
  var len = unescape(encodeURIComponent(body)).length;
  var hdr = ['HTTP/2 ' + st, 'server: nginx', 'date: ' + new Date(ctx.now()).toUTCString(), 'content-type: ' + ctype, 'content-length: ' + len, 'x-powered-by: Express', 'set-cookie: kst_session=stg-7f3a91c2; Path=/; Secure', ''];
  var shown = head ? hdr.join('\n') : (inc ? hdr.join('\n') + '\n' : '') + body;
  if (outF && outF !== '/dev/null') { var e = ctx.write(outF, shown); if (e) return { err: 'curl: (23) Failure writing output to destination', code: 23 }; shown = ''; }
  else if (outF === '/dev/null') shown = '';
  if (wfmt) shown += String(wfmt).replace(/\\n/g, '\n').replace(/%\{http_code\}|%\{response_code\}/g, String(st)).replace(/%\{size_download\}/g, String(head ? 0 : len)).replace(/%\{time_total\}/g, t.toFixed(6)).replace(/%\{content_type\}/g, ctype);
  var errOut = verbose ? '*   Trying 10.100.1.25:443...\n* Connected to portal-stg.kestrelmfg.example (10.100.1.25) port 443\n> ' + method + ' ' + pathp + (query ? '?' + query : '') + ' HTTP/2\n> Host: portal-stg.kestrelmfg.example\n<' : '';
  return { out: shown, err: errOut, code: 0, delay: Math.round(t * 1000) };
}
  },
  "checkov": {
   "summary": "Infrastructure-as-code scanner (Terraform)",
   "usage": "checkov -d DIR | -f FILE [--quiet] [--compact] [--check IDS] [-o json]",
   "path": "/usr/local/bin/checkov",
   "fn": function checkovFn(args, ctx) {
  var D = ctx.data, dir = null, file = null, quiet = false, compact = false, only = null, skip = null, fw = null, out = 'cli';
  for (var i = 0; i < args.length; i++) {
    var a = args[i];
    if (a === '-d' || a === '--directory') dir = args[++i];
    else if (a === '-f' || a === '--file') file = args[++i];
    else if (a === '--quiet') quiet = true;
    else if (a === '--compact') compact = true;
    else if (a === '--framework') fw = args[++i];
    else if (a === '--check' || a === '-c') only = String(args[++i]).split(',');
    else if (a === '--skip-check') skip = String(args[++i]).split(',');
    else if (a === '-o' || a === '--output') out = args[++i];
    else if (a === '-h' || a === '--help') return { out: 'usage: checkov [-d DIRECTORY | -f FILE] [--framework terraform] [--check IDS] [--skip-check IDS] [--quiet] [--compact] [-o cli|json]\n(Kestrel lab build: Terraform checks for AWS only)' };
    else return { err: 'checkov: error: unrecognized arguments: ' + a, code: 2 };
  }
  if (fw && fw !== 'terraform') return { err: 'kst lab: only --framework terraform is simulated (the portal repository is Terraform).', code: 2 };
  if (!dir && !file) return { err: 'checkov: error: one of the arguments -d/--directory -f/--file is required', code: 2 };
  var base = ctx.resolve(dir || file), root = ctx.resolve('~/portal-review/infra/portal');
  var fileName = null;
  if (file) { if (ctx.read(file) == null) return { err: 'checkov: error: file not found: ' + file, code: 2 }; fileName = '/' + base.split('/').pop(); if (base.indexOf(root) !== 0) return { out: 'terraform scan results:\n\nPassed checks: 0, Failed checks: 0, Skipped checks: 0\n' }; }
  else if (base !== root && base.indexOf(root) !== 0 && root.indexOf(base) !== 0) return { out: '' };
  var checks = D.checks.filter(function (c) { return (!fileName || c.file === fileName) && (!only || only.indexOf(c.id) >= 0) && (!skip || skip.indexOf(c.id) < 0); });
  var passed = 0; Object.keys(D.passed).forEach(function (f) { if (!fileName || '/' + f === fileName) passed += D.passed[f]; });
  if (only) passed = 0;
  var failed = checks.filter(function (c) { return c.st === 'FAILED'; }), skipped = checks.filter(function (c) { return c.st === 'SKIPPED'; });
  if (out === 'json') return { out: JSON.stringify({ check_type: 'terraform', results: { failed_checks: failed.map(function (c) { return { check_id: c.id, check_name: c.title, resource: c.res, file_path: c.file, file_line_range: [c.start, c.end] }; }), skipped_checks: skipped.map(function (c) { return { check_id: c.id, resource: c.res, file_path: c.file, suppress_comment: c.reason }; }) }, summary: { passed: passed, failed: failed.length, skipped: skipped.length, parsing_errors: 0, resource_count: 15 } }, null, 2) };
  var L = [];
  if (!quiet) L.push('', '       _               _', '   ___| |__   ___  ___| | _______   __', '  / __| \'_ \\ / _ \\/ __| |/ / _ \\ \\ / /', ' | (__| | | |  __/ (__|   < (_) \\ V /', '  \\___|_| |_|\\___|\\___|_|\\_\\___/ \\_/', '', 'By Prisma Cloud | version: 3.2.255 (Kestrel lab build)', '');
  L.push('terraform scan results:', '', 'Passed checks: ' + passed + ', Failed checks: ' + failed.length + ', Skipped checks: ' + skipped.length, '');
  if (!quiet && passed) L.push('(' + passed + ' PASSED checks are not printed in this lab build. Add --quiet to hide this line.)', '');
  failed.concat(quiet ? [] : skipped).forEach(function (c) {
    L.push('Check: ' + c.id + ': "' + c.title + '"');
    L.push('\t' + c.st + ' for resource: ' + c.res);
    if (c.reason) L.push('\tSuppress comment: ' + c.reason);
    L.push('\tFile: ' + c.file + ':' + c.start + '-' + c.end);
    if (!compact && c.st === 'FAILED') {
      var txt = ctx.read('~/portal-review/infra/portal' + c.file) || '';
      var lines = txt.split('\n');
      L.push('');
      for (var n = c.start; n <= c.end; n++) L.push('\t\t' + n + (n < 10 ? '  ' : ' ') + '| ' + (lines[n - 1] || ''));
      L.push('');
    }
  });
  if (quiet && skipped.length) { skipped.forEach(function (c) { L.push('Check: ' + c.id + ': "' + c.title + '"', '\tSKIPPED for resource: ' + c.res, '\tSuppress comment: ' + c.reason, '\tFile: ' + c.file + ':' + c.start + '-' + c.end); }); }
  return { out: L.join('\n'), code: failed.length ? 1 : 0 };
}
  },
  "trivy": {
   "summary": "Container image scanner (cached report for the portal API image)",
   "usage": "trivy image [--severity LIST] [--ignore-unfixed] [--format json] IMAGE",
   "path": "/usr/local/bin/trivy",
   "fn": function trivyFn(args, ctx) {
  var D = ctx.data, sev = null, unfixed = false, fmt = 'table', target = null, out = null, sub = args[0], exitCode = 0, pkgTypes = null;
  if (!sub || sub === '-h' || sub === '--help') return { out: 'Usage: trivy image [--severity LIST] [--ignore-unfixed] [--pkg-types os,library] [--format table|json] [--exit-code N] [-o FILE] IMAGE\n(Kestrel lab: the portal API image report from 2027-03-24 is cached on this host.)' };
  if (sub !== 'image' && sub !== 'i') return { err: 'kst lab: only "trivy image" is simulated here (the cached portal API image report).', code: 1 };
  for (var i = 1; i < args.length; i++) {
    var a = args[i];
    if (a === '--severity' || a === '-s') sev = String(args[++i]).toUpperCase().split(',');
    else if (/^--severity=/.test(a)) sev = a.slice(11).toUpperCase().split(',');
    else if (a === '--ignore-unfixed') unfixed = true;
    else if (a === '--format' || a === '-f') fmt = args[++i];
    else if (a === '--exit-code') exitCode = +args[++i];
    else if (a === '--pkg-types' || a === '--vuln-type') pkgTypes = String(args[++i]).split(',');
    else if (a === '-o' || a === '--output') out = args[++i];
    else if (a === '-q' || a === '--quiet' || a === '--skip-db-update' || a === '--offline-scan') { }
    else if (a.charAt(0) === '-') return { err: 'Error: unknown flag: ' + a, code: 1 };
    else target = a;
  }
  var R = JSON.parse(ctx.readRaw(D.trivyPath));
  if (!target) return { err: '2027-03-24T14:30:02-05:00\tFATAL\tFatal error\timage scan error: an image name is required', code: 1 };
  var want = R.ArtifactName, short = want.split('/').pop();
  if (target !== want && target !== short && target !== 'portal-api:2.4.1') return { err: '2027-03-24T14:30:02-05:00\tFATAL\tFatal error\tunable to find the specified image "' + target + '" (kst lab: the cached image is ' + want + ')', code: 1 };
  var res = R.Results.map(function (r) {
    var vs = (r.Vulnerabilities || []).filter(function (v) { return (!sev || sev.indexOf(v.Severity) >= 0) && (!unfixed || v.Status === 'fixed'); });
    return { r: r, vs: vs };
  }).filter(function (x) { return !pkgTypes || pkgTypes.indexOf(x.r.Class === 'os-pkgs' ? 'os' : 'library') >= 0; });
  var any = res.some(function (x) { return x.vs.length; });
  if (fmt === 'json') {
    var copy = JSON.parse(JSON.stringify(R));
    copy.Results = res.map(function (x) { var c = JSON.parse(JSON.stringify(x.r)); c.Vulnerabilities = x.vs; return c; });
    var js = JSON.stringify(copy, null, 2);
    if (out) { ctx.write(out, js + '\n'); return { out: '', code: any ? exitCode : 0 }; }
    return { out: js, code: any ? exitCode : 0 };
  }
  var L = [];
  function line(ch, n) { var s = ''; while (s.length < n) s += ch; return s; }
  res.forEach(function (x) {
    var r = x.r, vs = x.vs, cnt = {};
    vs.forEach(function (v) { cnt[v.Severity] = (cnt[v.Severity] || 0) + 1; });
    var order = sev || ['UNKNOWN', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
    L.push('', r.Target + (r.Class === 'lang-pkgs' ? ' (node-pkg)' : ''), line('=', (r.Target + (r.Class === 'lang-pkgs' ? ' (node-pkg)' : '')).length));
    L.push('Total: ' + vs.length + ' (' + order.map(function (s) { return s + ': ' + (cnt[s] || 0); }).join(', ') + ')', '');
    if (!vs.length) return;
    var head = ['Library', 'Vulnerability', 'Severity', 'Status', 'Installed Version', 'Fixed Version', 'Title'];
    var rows = vs.slice().sort(function (a, b) { return a.PkgName < b.PkgName ? -1 : a.PkgName > b.PkgName ? 1 : 0; }).map(function (v) { var t = v.Title || ''; if (t.length > 46) t = t.slice(0, 43) + '...'; return [v.PkgName, v.VulnerabilityID, v.Severity, v.Status || '', v.InstalledVersion || '', v.FixedVersion || '', t]; });
    var w = head.map(function (h, j) { var m = h.length; rows.forEach(function (rr) { if (rr[j].length > m) m = rr[j].length; }); return m; });
    function row(c) { return '\u2502 ' + c.map(function (v, j) { var s = v; while (s.length < w[j]) s += ' '; return s; }).join(' \u2502 ') + ' \u2502'; }
    function bar(l, m, r) { return l + w.map(function (n) { return line('\u2500', n + 2); }).join(m) + r; }
    L.push(bar('\u250c', '\u252c', '\u2510'), row(head), bar('\u251c', '\u253c', '\u2524'));
    rows.forEach(function (rr, j) { L.push(row(rr)); if (j < rows.length - 1) L.push(bar('\u251c', '\u253c', '\u2524')); });
    L.push(bar('\u2514', '\u2534', '\u2518'));
  });
  var text = L.join('\n');
  if (out) { ctx.write(out, text + '\n'); return { out: '', code: any ? exitCode : 0 }; }
  return { out: text, code: any ? exitCode : 0 };
}
  },
  "wget": {
   "summary": "wget is blocked on the scanner",
   "hide": true,
   "cases": [
    {
     "any": true,
     "err": "wget: outbound connections from KST-VSCAN-01 are limited to scan traffic. Use nmap or the scanner console.",
     "code": 1
    }
   ]
  },
  "nmap": {
   "summary": "Not needed today",
   "hide": true,
   "cases": [
    {
     "any": true,
     "err": "kst lab: today is application, container and IaC review. Network scanning was Monday and Tuesday.",
     "code": 1
    }
   ]
  }
 }
});
