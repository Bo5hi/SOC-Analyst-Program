SOC_TOOLS.registerData('terminal', 'w05-zeek-hunt', {
 "title": "Zeek beacon hunt on KST-NSM-01",
 "flavor": "bash",
 "hostname": "kst-nsm-01",
 "fqdn": "kst-nsm-01.corp.kestrelmfg.example",
 "ip": "10.20.3.20",
 "user": "analyst",
 "now": "2027-02-10 00:30:00",
 "uname": {
  "release": "5.15.0-127-generic",
  "version": "#137-Ubuntu SMP Fri Nov 13 10:12:44 UTC 2026"
 },
 "brief": "<p>Tuesday 2027-02-09, 18:30 CST. You are on the Zeek sensor KST-NSM-01. The day's Zeek logs for the 12 Plant 1 laptops are in <code>~/hunt/plant1-2027-02-09</code>. Find the pair that beacons with <code>zeek-cut</code>, <code>sort</code>, <code>uniq</code>, <code>awk</code> and <code>grep</code>. Start with <code>cat hunt/plant1-2027-02-09/README.txt</code>.</p>",
 "motd": [
  "Welcome to Ubuntu 22.04.5 LTS (GNU/Linux 5.15.0-127-generic x86_64)",
  "",
  " KST-NSM-01  Zeek and Suricata sensor, internet edge  (Kestrel SOC)",
  " Authorized use only. Activity is logged.",
  "",
  "Last login: Tue Feb  9 22:41:07 2027 from 10.20.3.25"
 ],
 "hints": [
  {
   "cmd": "cd hunt/plant1-2027-02-09 && ls -l",
   "note": "Go to the hunt folder"
  },
  {
   "cmd": "head -9 conn.log",
   "note": "The Zeek header lines"
  },
  {
   "cmd": "zeek-cut -d ts id.orig_h id.resp_h id.resp_p conn_state < conn.log | head",
   "note": "Pick columns by name"
  },
  {
   "cmd": "zeek-cut id.orig_h id.resp_h < conn.log | sort | uniq -c | sort -rn | head",
   "note": "Busiest pairs"
  },
  {
   "cmd": "zeek-cut query < dns.log | sort | uniq -c | sort -rn | head",
   "note": "Most queried names"
  }
 ],
 "defaults": {
  "owner": "root",
  "group": "root",
  "mtime": "2026-11-02 09:00"
 },
 "writable": [
  "/tmp",
  "/home/analyst"
 ],
 "fs": {
  "/etc/hostname": "kst-nsm-01\n",
  "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nzeek:x:998:998:Zeek sensor:/opt/zeek:/usr/sbin/nologin\nanalyst:x:1000:1000:SOC analyst,,,:/home/analyst:/bin/bash\n",
  "/etc/group": "root:x:0:\nzeek:x:998:analyst\nanalyst:x:1000:\n",
  "/home/analyst/": {
   "owner": "analyst",
   "group": "analyst",
   "mode": "750"
  },
  "/home/analyst/hunt/": {
   "owner": "analyst",
   "group": "analyst",
   "mode": "750",
   "mtime": "2027-02-10 00:12"
  },
  "/home/analyst/hunt/plant1-2027-02-09/": {
   "owner": "analyst",
   "group": "analyst",
   "mode": "750",
   "mtime": "2027-02-10 00:12"
  },
  "/home/analyst/hunt/plant1-2027-02-09/README.txt": {
   "owner": "analyst",
   "group": "analyst",
   "mode": "640",
   "mtime": "2027-02-10 00:12",
   "content": "Weekly beacon hunt, Plant 1 (Sedalia) laptops\n==============================================\nWindow: 2027-02-09 00:00 to 24:00 UTC (Monday 18:00 to Tuesday 18:00 CST).\nconn.log  connections from the 12 Plant 1 laptops that left Kestrel\ndns.log   the same laptops' queries to KST-DC-01 and KST-DC-02\nssl.log   TLS details (server_name, version, validation_status) by uid\nbeacon-report.txt   RITA-style scores for pairs with 20+ connections\nassets.txt          Plant 1 laptop names\napproved-services.txt   Kestrel approved external services (excerpt)\n\nExercises\n1. Read the #fields line of each log. Which field is the originator, which the responder?\n2. Count connections per source and destination pair. Which pair is busiest?\n3. For the busiest pair, count connections by conn_state.\n4. For the same pair, count orig_bytes values. How many different sizes do you see?\n5. Take one uid from the pair and grep for it in ssl.log.\n6. Count how many different laptops queried each domain in dns.log.\n\nReminder: zeek-cut reads the log on standard input:  zeek-cut FIELDS < conn.log\nAdd -d to turn ts into a readable UTC time.\n"
  },
  "/home/analyst/hunt/plant1-2027-02-09/conn.log": {
   "owner": "zeek",
   "group": "zeek",
   "mode": "644",
   "mtime": "2027-02-10 00:00",
   "blob": "w05-zeek-hunt--conn"
  },
  "/home/analyst/hunt/plant1-2027-02-09/dns.log": {
   "owner": "zeek",
   "group": "zeek",
   "mode": "644",
   "mtime": "2027-02-10 00:00",
   "blob": "w05-zeek-hunt--dns"
  },
  "/home/analyst/hunt/plant1-2027-02-09/ssl.log": {
   "owner": "zeek",
   "group": "zeek",
   "mode": "644",
   "mtime": "2027-02-10 00:00",
   "blob": "w05-zeek-hunt--ssl"
  },
  "/home/analyst/hunt/plant1-2027-02-09/beacon-report.txt": {
   "owner": "analyst",
   "group": "analyst",
   "mode": "640",
   "mtime": "2027-02-10 00:11",
   "content": "Kestrel beacon triage report  |  RITA-style scoring (simplified, see Day 2 lesson)\nInput: w05-d2-conn.log  window 2027-02-09 00:00 to 2027-02-10 00:00 UTC  pairs with 20 or more connections\n\nscore   src            dst              conns  median_int_s  int_MADM_s  median_orig_bytes  bytes_MADM  ts_skew  ts_madm  ds_skew  ds_madm  count\n0.93    10.30.8.57     198.51.100.73      290         296.3        14.7               1188           0     0.89     0.75     1.00     1.00   1.00\n0.62    10.30.8.57     198.51.100.90       48        1800.7         1.4               6065        1789     0.85     1.00     1.00     0.00   0.24\n0.61    10.30.6.12     198.51.100.90       48        1799.6         1.3               5800        1995     0.95     1.00     0.88     0.00   0.24\n0.61    10.30.5.33     198.51.100.90       48        1800.8         1.6               4916        1644     0.93     1.00     0.89     0.00   0.24\n0.61    10.30.8.61     198.51.100.90       48        1799.9         1.4               5032        2059     0.94     1.00     0.85     0.00   0.24\n0.58    10.30.2.27     198.51.100.90       48        1799.7         1.2               5282        1473     0.96     1.00     0.73     0.00   0.24\n0.58    10.30.9.10     198.51.100.90       48        1799.7         1.5               4696        1699     0.98     1.00     0.69     0.00   0.24\n0.58    10.30.7.22     198.51.100.90       48        1800.1         1.4               6840        2692     0.74     1.00     0.90     0.00   0.24\n0.55    10.30.9.24     198.51.100.90       48        1800.2         1.6               5072        1765     0.79     1.00     0.73     0.00   0.24\n0.54    10.30.6.19     198.51.100.90       48        1799.6         1.2               5717        2325     0.68     1.00     0.77     0.00   0.24\n0.52    10.30.3.40     198.51.100.90       48        1799.3         1.2               4891        1871     0.69     1.00     0.67     0.00   0.24\n0.51    10.30.5.41     198.51.100.90       48        1800.1         1.8               5061        1616     0.84     0.99     0.46     0.00   0.24\n0.48    10.30.2.14     198.51.100.90       48        1800.6         1.2               4951        1832     0.55     1.00     0.60     0.00   0.24\n"
  },
  "/home/analyst/hunt/plant1-2027-02-09/assets.txt": {
   "owner": "analyst",
   "group": "analyst",
   "mode": "640",
   "mtime": "2027-02-10 00:12",
   "content": "ip            host          dept\n10.30.2.14    KST-LT-0302   Plant 1 production\n10.30.2.27    KST-LT-0315   Plant 1 production\n10.30.3.40    KST-LT-0333   Plant 1 quality\n10.30.5.33    KST-LT-0347   Plant 1 maintenance\n10.30.5.41    KST-LT-0351   Plant 1 maintenance\n10.30.6.12    KST-LT-0360   Plant 1 logistics\n10.30.6.19    KST-LT-0364   Plant 1 logistics\n10.30.7.22    KST-LT-0372   Plant 1 planning\n10.30.8.57    KST-LT-0388   Plant 1 planning\n10.30.8.61    KST-LT-0390   Plant 1 planning\n10.30.9.10    KST-LT-0395   Plant 1 office\n10.30.9.24    KST-LT-0398   Plant 1 office\n"
  },
  "/home/analyst/hunt/plant1-2027-02-09/approved-services.txt": {
   "owner": "analyst",
   "group": "analyst",
   "mode": "640",
   "mtime": "2027-02-10 00:12",
   "content": "domain                              purpose\nmail.collab-suite.example           email\nteams.collab-suite.example          chat\nlogin.idp-service.example           single sign-on\nupdates.osvendor.example            operating system updates\ningest.edr-vendor.example           EDR agent telemetry (contracted EDR provider)\nerp-cloud.supplier-net.example      supplier ordering portal\ncdn.pumpparts-catalog.example       parts catalog\nstatic.cdn-edge.example             parts catalog content delivery network\n"
  }
 },
 "programs": {
  "curl": {
   "summary": "curl (blocked on the sensor)",
   "cases": [
    {
     "match": ".*",
     "err": "curl: outbound connections from KST-NSM-01 are blocked. The sensor only listens; investigate with the logs you have.",
     "code": 1
    }
   ]
  },
  "wget": {
   "summary": "wget (blocked on the sensor)",
   "cases": [
    {
     "match": ".*",
     "err": "wget: outbound connections from KST-NSM-01 are blocked. The sensor only listens; investigate with the logs you have.",
     "code": 1
    }
   ]
  },
  "nc": {
   "summary": "nc (blocked on the sensor)",
   "cases": [
    {
     "match": ".*",
     "err": "nc: outbound connections from KST-NSM-01 are blocked. The sensor only listens; investigate with the logs you have.",
     "code": 1
    }
   ]
  },
  "ssh": {
   "summary": "ssh (blocked on the sensor)",
   "cases": [
    {
     "match": ".*",
     "err": "ssh: outbound connections from KST-NSM-01 are blocked. The sensor only listens; investigate with the logs you have.",
     "code": 1
    }
   ]
  }
 }
});
