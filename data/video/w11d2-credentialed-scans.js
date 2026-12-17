window.SOC_VIDEOS = window.SOC_VIDEOS || {};
window.SOC_VIDEOS["w11d2-credentialed-scans"] = {
 "id": "w11d2-credentialed-scans",
 "title": "Credentialed scans and validating findings",
 "src": "media/video/w11d2-credentialed-scans.mp4",
 "poster": "media/video/w11d2-credentialed-scans.jpg",
 "seconds": 263,
 "cues": [
  {
   "start": 0.8,
   "end": 7.548,
   "text": "A server owner looks at your scan report and says, \"That's wrong. We patched that.\" Sometimes they're right."
  },
  {
   "start": 7.898,
   "end": 15.249,
   "text": "So let's look at what a credentialed scan sees that an outside scan can't, and how you prove which findings are real."
  },
  {
   "start": 15.949,
   "end": 22.832,
   "text": "A non-credentialed scan sees what an outside attacker sees: open ports, banners, and how the protocols behave."
  },
  {
   "start": 23.182,
   "end": 36.169,
   "text": "A credentialed, or authenticated, scan logs in: Secure Shell on Linux, Windows file sharing and Windows Management Instrumentation on Windows. Then it reads the system directly."
  },
  {
   "start": 36.87,
   "end": 46.151,
   "text": "Here's where the difference shows. Is OpenSSH patched? The outside scan guesses from the banner. The credentialed scan reads the exact package version."
  },
  {
   "start": 46.501,
   "end": 55.491,
   "text": "An old browser, Java or 7-Zip on a server? There's no listening port, so the outside scan can't see it at all."
  },
  {
   "start": 55.841,
   "end": 63.936,
   "text": "Same with a vulnerable kernel, or whether the host meets a benchmark like your password policy. Only the credentialed scan can tell you."
  },
  {
   "start": 64.286,
   "end": 70.366,
   "text": "So credentialed scans find several times more true vulnerabilities, with fewer false positives."
  },
  {
   "start": 70.716,
   "end": 77.086,
   "text": "Both still have a place. The outside scan shows exposure. The credentialed scan shows the real patch state."
  },
  {
   "start": 77.786,
   "end": 87.485,
   "text": "Now, a credentialed scan only helps if the login actually worked. Kestrel's scans use a dedicated account called svc_scan."
  },
  {
   "start": 87.835,
   "end": 96.333,
   "text": "In Nessus, open the Scan Information plugin, 19506. You want to see \"Credentialed checks: yes.\""
  },
  {
   "start": 96.683,
   "end": 107.538,
   "text": "In Greenbone, look for the Authenticated Scan, Local Security Checks Info Consolidation result, and make sure there aren't any \"login failed\" results."
  },
  {
   "start": 107.888,
   "end": 117.365,
   "text": "If the login failed, everything for that host is the outside view only. You'll miss real vulnerabilities and get banner-based false positives."
  },
  {
   "start": 117.715,
   "end": 129.892,
   "text": "And guard that account. It's an admin key to every server. Alert on any svc_scan logon from anywhere other than the scanner, 10.20.5.40."
  },
  {
   "start": 130.592,
   "end": 137.266,
   "text": "Next, validation. The outcome words you learned in week 1 apply to scan results, too."
  },
  {
   "start": 137.616,
   "end": 146.136,
   "text": "True positive: the scanner reports a vulnerability, and it's really there. True negative: nothing there, nothing reported."
  },
  {
   "start": 146.486,
   "end": 149.899,
   "text": "False positive: it reports a vulnerability that isn't there."
  },
  {
   "start": 150.249,
   "end": 155.739,
   "text": "False negative is the dangerous one. The vulnerability is there, and the scanner said nothing."
  },
  {
   "start": 156.089,
   "end": 165.89,
   "text": "Common causes: failed credentials, filtered ports, a service on a port you didn't scan, a stale feed, or a host left out of scope."
  },
  {
   "start": 166.59,
   "end": 183.676,
   "text": "Here's the false positive you'll see constantly. Ubuntu 22.04 doesn't jump OpenSSH from 8.9p1 to 9.8p1. It backports the fix into its own 8.9p1 package."
  },
  {
   "start": 184.026,
   "end": 194.47,
   "text": "So the banner still says 8.9p1. A banner check compares that with 9.8p1, and flags the server as vulnerable."
  },
  {
   "start": 194.82,
   "end": 207.658,
   "text": "But on the host, the installed package ends in ubuntu0.13, newer than the fixed ubuntu0.10. It's patched. False positive."
  },
  {
   "start": 208.008,
   "end": 215.945,
   "text": "Compare versions with the package manager's rules, like dpkg --compare-versions, not by eye."
  },
  {
   "start": 216.295,
   "end": 226.169,
   "text": "One trap: a compensating control, like a web application firewall rule, doesn't make a finding false. The vulnerability is real. The risk is just lower."
  },
  {
   "start": 226.869,
   "end": 229.447,
   "text": "Alright, three things to take into the exam."
  },
  {
   "start": 229.797,
   "end": 236.604,
   "text": "A credentialed scan shows the real patch state. A non-credentialed scan shows what an outsider can see."
  },
  {
   "start": 236.954,
   "end": 245.618,
   "text": "If a host shows far fewer findings than expected, or lots of version findings on a patched Linux server, think credentials first."
  },
  {
   "start": 245.968,
   "end": 252.526,
   "text": "And the best way to cut false positives across the whole estate is credentialed scanning, not tuning out the checks."
  },
  {
   "start": 252.876,
   "end": 262.138,
   "text": "Now head to the lab. You'll compare two scans of six Kestrel servers, then validate six disputed findings yourself, right on the hosts."
  }
 ]
};
