window.SOC_VIDEOS = window.SOC_VIDEOS || {};
window.SOC_VIDEOS["w11d2-credentialed-scans"] = {
 "id": "w11d2-credentialed-scans",
 "title": "Credentialed scans and validating findings",
 "src": "media/video/w11d2-credentialed-scans.mp4",
 "poster": "media/video/w11d2-credentialed-scans.jpg",
 "seconds": 243,
 "cues": [
  {
   "start": 0.8,
   "end": 7.925,
   "text": "A server owner looks at your scan report and says, \"That's wrong. We patched that.\" Sometimes they're right."
  },
  {
   "start": 8.275,
   "end": 14.64,
   "text": "So let's look at what a credentialed scan sees that an outside scan can't, and how you prove which findings are real."
  },
  {
   "start": 15.34,
   "end": 22.59,
   "text": "A non-credentialed scan sees what an outside attacker sees: open ports, banners, and how the protocols behave."
  },
  {
   "start": 22.94,
   "end": 33.065,
   "text": "A credentialed, or authenticated, scan logs in, over SSH for Linux or SMB and WMI for Windows. Then it reads the system directly."
  },
  {
   "start": 33.765,
   "end": 43.645,
   "text": "Here's where the difference shows. Is OpenSSH patched? The outside scan guesses from the banner. The credentialed scan reads the exact package version."
  },
  {
   "start": 43.995,
   "end": 51.545,
   "text": "An old browser, Java or 7-Zip on a server? There's no listening port, so the outside scan can't see it at all."
  },
  {
   "start": 51.895,
   "end": 59.86,
   "text": "Same with a vulnerable kernel, or whether the host meets a benchmark like your password policy. Only the credentialed scan can tell you."
  },
  {
   "start": 60.21,
   "end": 66.495,
   "text": "So credentialed scans find several times more true vulnerabilities, with fewer false positives."
  },
  {
   "start": 66.845,
   "end": 74.04,
   "text": "Both still have a place. The outside scan shows exposure. The credentialed scan shows the real patch state."
  },
  {
   "start": 74.74,
   "end": 83.145,
   "text": "Now, a credentialed scan only helps if the login actually worked. Kestrel's scans use a dedicated account called svc_scan."
  },
  {
   "start": 83.495,
   "end": 91.905,
   "text": "In Nessus, open the Scan Information plugin, 19506. You want to see \"Credentialed checks: yes.\""
  },
  {
   "start": 92.255,
   "end": 101.05,
   "text": "In Greenbone, look for the Authenticated Scan, LSC Info Consolidation result, and make sure there aren't any \"login failed\" results."
  },
  {
   "start": 101.4,
   "end": 110,
   "text": "If the login failed, everything for that host is the outside view only. You'll miss real vulnerabilities and get banner-based false positives."
  },
  {
   "start": 110.35,
   "end": 120.915,
   "text": "And guard that account. It's an admin key to every server. Alert on any svc_scan logon from anywhere other than the scanner, 10.20.5.40."
  },
  {
   "start": 121.615,
   "end": 128.165,
   "text": "Next, validation. The outcome words you learned in week 1 apply to scan results, too."
  },
  {
   "start": 128.515,
   "end": 136.71,
   "text": "True positive: the scanner reports a vulnerability, and it's really there. True negative: nothing there, nothing reported."
  },
  {
   "start": 137.06,
   "end": 141.09,
   "text": "False positive: it reports a vulnerability that isn't there."
  },
  {
   "start": 141.44,
   "end": 147.42,
   "text": "False negative is the dangerous one. The vulnerability is there, and the scanner said nothing."
  },
  {
   "start": 147.77,
   "end": 156.835,
   "text": "Common causes: failed credentials, filtered ports, a service on a port you didn't scan, a stale feed, or a host left out of scope."
  },
  {
   "start": 157.535,
   "end": 171.19,
   "text": "Here's the false positive you'll see constantly. Ubuntu 22.04 doesn't jump OpenSSH from 8.9p1 to 9.8p1. It backports the fix into its own 8.9p1 package."
  },
  {
   "start": 171.54,
   "end": 179.95,
   "text": "So the banner still says 8.9p1. A banner check compares that with 9.8p1, and flags the server as vulnerable."
  },
  {
   "start": 180.3,
   "end": 190.255,
   "text": "But on the host, the installed package ends in ubuntu0.13, newer than the fixed ubuntu0.10. It's patched. False positive."
  },
  {
   "start": 190.605,
   "end": 196.94,
   "text": "Compare versions with the package manager's rules, like dpkg --compare-versions, not by eye."
  },
  {
   "start": 197.29,
   "end": 206.735,
   "text": "One trap: a compensating control, like a WAF rule, doesn't make a finding false. The vulnerability is real. The risk is just lower."
  },
  {
   "start": 207.435,
   "end": 210.735,
   "text": "Alright, three things to take into the exam."
  },
  {
   "start": 211.085,
   "end": 217.315,
   "text": "A credentialed scan shows the real patch state. A non-credentialed scan shows what an outsider can see."
  },
  {
   "start": 217.665,
   "end": 225.6,
   "text": "If a host shows far fewer findings than expected, or lots of version findings on a patched Linux server, think credentials first."
  },
  {
   "start": 225.95,
   "end": 232.445,
   "text": "And the best way to cut false positives across the whole estate is credentialed scanning, not tuning out the checks."
  },
  {
   "start": 232.795,
   "end": 241.99,
   "text": "Now head to the lab. You'll compare two scans of six Kestrel servers, then validate six disputed findings yourself, right on the hosts."
  }
 ]
};
