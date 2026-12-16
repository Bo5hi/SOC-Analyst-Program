window.SOC_VIDEOS = window.SOC_VIDEOS || {};
window.SOC_VIDEOS["w09d2-ioc-ttp-pyramid"] = {
 "id": "w09d2-ioc-ttp-pyramid",
 "title": "IOCs, TTPs and the Pyramid of Pain",
 "src": "media/video/w09d2-ioc-ttp-pyramid.mp4",
 "poster": "media/video/w09d2-ioc-ttp-pyramid.jpg",
 "seconds": 225,
 "cues": [
  {
   "start": 0.8,
   "end": 9.23,
   "text": "An advisory lands with a list of IP addresses and hashes, plus a section on how the actor operates. Which part deserves your time?"
  },
  {
   "start": 9.58,
   "end": 13.845,
   "text": "That's today's question, and the Pyramid of Pain is how you answer it."
  },
  {
   "start": 14.545,
   "end": 23.94,
   "text": "You're working with two kinds of evidence. An IOC, an indicator of compromise, is an artifact that shows a system was probably compromised."
  },
  {
   "start": 24.29,
   "end": 32.995,
   "text": "A hash, a C2 domain, an IP address, a file path. You usually match it exactly, and often after the fact."
  },
  {
   "start": 33.345,
   "end": 42.255,
   "text": "TTPs, tactics, techniques and procedures, describe how a particular actor operates. Think ATT&CK techniques."
  },
  {
   "start": 42.605,
   "end": 52.49,
   "text": "For example: the actor creates scheduled tasks under fake Windows folders, and dumps LSASS with rundll32 and comsvcs.dll."
  },
  {
   "start": 52.84,
   "end": 58.215,
   "text": "Detect that behavior, and you still catch them after they change their tools or their servers."
  },
  {
   "start": 58.915,
   "end": 65.445,
   "text": "David Bianco's Pyramid of Pain ranks indicators by how much it hurts the attacker when you detect and block them."
  },
  {
   "start": 65.795,
   "end": 73.185,
   "text": "At the bottom, hash values. Trivial. Change one byte or recompile, and the hash is brand new."
  },
  {
   "start": 73.535,
   "end": 79.265,
   "text": "IP addresses are easy. A cloud server or a proxy gives them a new one in seconds."
  },
  {
   "start": 79.615,
   "end": 85.29,
   "text": "Domain names are simple. Registering a new one costs a few dollars and a few minutes."
  },
  {
   "start": 85.64,
   "end": 95.9,
   "text": "Network and host artifacts, like a distinctive user agent or a scheduled task name, are annoying. The attacker has to change their tool's configuration and redeploy it."
  },
  {
   "start": 96.25,
   "end": 101.31,
   "text": "Tools are challenging. They have to find or build a new one, and test it."
  },
  {
   "start": 101.66,
   "end": 108.075,
   "text": "And at the top, TTPs. Tough. Now they have to learn and practice a whole new way of operating."
  },
  {
   "start": 108.775,
   "end": 116.945,
   "text": "Remember yesterday's four levels of intelligence? Raw indicators are technical intelligence. TTPs are tactical."
  },
  {
   "start": 117.295,
   "end": 125.125,
   "text": "Technical intel is the easiest to automate, and the quickest to go stale, because attackers swap IPs and recompile malware cheaply."
  },
  {
   "start": 125.475,
   "end": 130.78,
   "text": "Tactical intel lasts much longer, because changing how you operate is expensive."
  },
  {
   "start": 131.13,
   "end": 136.405,
   "text": "So a SOC that only matches IOCs is always one infrastructure change behind."
  },
  {
   "start": 136.755,
   "end": 145.385,
   "text": "You saw it in yesterday's feedback example, too. Tier 3 said the indicators were stale, but the TTP section led to a finding."
  },
  {
   "start": 146.085,
   "end": 155.12,
   "text": "Now, that doesn't make IOCs worthless. They're fast to deploy, almost never a false positive when they're correct, and great for scoping."
  },
  {
   "start": 155.47,
   "end": 162.795,
   "text": "Block the recent, specific ones. Use the older ones for retrospective searches back through your stored logs."
  },
  {
   "start": 163.145,
   "end": 171.915,
   "text": "TTPs are what you hunt. You look for the behavior itself, and a good hunt becomes a detection that survives the attacker's next tool swap."
  },
  {
   "start": 172.265,
   "end": 179.99,
   "text": "So if an advisory's IPs are months old, but it describes how the actor sets up persistence, you hunt for that persistence."
  },
  {
   "start": 180.34,
   "end": 186.48,
   "text": "Go ahead and block the old IPs too, it's cheap. It just shouldn't be your main response."
  },
  {
   "start": 187.18,
   "end": 190.48,
   "text": "Alright, three things to take into the exam."
  },
  {
   "start": 190.83,
   "end": 197.28,
   "text": "The easiest indicator for an attacker to change is a hash value. The hardest is their TTPs."
  },
  {
   "start": 197.63,
   "end": 205.18,
   "text": "Raw indicators are technical intelligence, and they go stale fast. TTPs are tactical, and they last."
  },
  {
   "start": 205.53,
   "end": 213.3,
   "text": "And when an advisory's indicators are old, the most useful part is the TTPs and the detection guidance, not the IP list."
  },
  {
   "start": 213.65,
   "end": 223.205,
   "text": "Now head to the lab. You'll build the SLAG RIVER event, then sweep 30 days of logs for its indicators. Watch which ones still turn anything up."
  }
 ]
};
