window.SOC_VIDEOS = window.SOC_VIDEOS || {};
window.SOC_VIDEOS["w09d2-ioc-ttp-pyramid"] = {
 "id": "w09d2-ioc-ttp-pyramid",
 "title": "IOCs, TTPs and the Pyramid of Pain",
 "src": "media/video/w09d2-ioc-ttp-pyramid.mp4",
 "poster": "media/video/w09d2-ioc-ttp-pyramid.jpg",
 "seconds": 231,
 "cues": [
  {
   "start": 0.8,
   "end": 9.414,
   "text": "An advisory lands with a list of network addresses and hashes, plus a section on how the actor operates. Which part deserves your time?"
  },
  {
   "start": 9.764,
   "end": 14.157,
   "text": "That's today's question, and the Pyramid of Pain is how you answer it."
  },
  {
   "start": 14.857,
   "end": 23.274,
   "text": "You're working with two kinds of evidence. An indicator of compromise is an artifact that shows a system was probably compromised."
  },
  {
   "start": 23.624,
   "end": 33.245,
   "text": "A hash, a command-and-control domain, a network address, a file path. You usually match it exactly, and often after the fact."
  },
  {
   "start": 33.595,
   "end": 41.339,
   "text": "Tactics, techniques and procedures describe how a particular actor operates. Think ATT&CK techniques."
  },
  {
   "start": 41.689,
   "end": 56.665,
   "text": "For example: the actor creates scheduled tasks under fake Windows folders, and dumps the Local Security Authority process with rundll32 and comsvcs.dll."
  },
  {
   "start": 57.015,
   "end": 62.178,
   "text": "Detect that behavior, and you still catch them after they change their tools or their servers."
  },
  {
   "start": 62.878,
   "end": 69.422,
   "text": "David Bianco's Pyramid of Pain ranks indicators by how much it hurts the attacker when you detect and block them."
  },
  {
   "start": 69.772,
   "end": 77.821,
   "text": "At the bottom, hash values. Trivial. Change one byte or recompile, and the hash is brand new."
  },
  {
   "start": 78.171,
   "end": 83.628,
   "text": "Network addresses are easy. A cloud server or a proxy gives them a new one in seconds."
  },
  {
   "start": 83.978,
   "end": 89.29,
   "text": "Domain names are simple. Registering a new one costs a few dollars and a few minutes."
  },
  {
   "start": 89.64,
   "end": 100.452,
   "text": "Network and host artifacts, like a distinctive user agent or a scheduled task name, are annoying. The attacker has to change their tool's configuration and redeploy it."
  },
  {
   "start": 100.802,
   "end": 104.806,
   "text": "Tools are challenging. They have to find or build a new one, and test it."
  },
  {
   "start": 105.156,
   "end": 113.149,
   "text": "And at the top, tactics, techniques and procedures. Tough. Now they have to learn and practice a whole new way of operating."
  },
  {
   "start": 113.849,
   "end": 121.731,
   "text": "Remember yesterday's four levels of intelligence? Raw indicators are technical intelligence. Tactics, techniques and procedures are tactical."
  },
  {
   "start": 122.081,
   "end": 129.561,
   "text": "Technical intel is the easiest to automate, and the quickest to go stale, because attackers swap addresses and recompile malware cheaply."
  },
  {
   "start": 129.911,
   "end": 134.761,
   "text": "Tactical intel lasts much longer, because changing how you operate is expensive."
  },
  {
   "start": 135.111,
   "end": 140.706,
   "text": "So a security team that only matches indicators of compromise is always one infrastructure change behind."
  },
  {
   "start": 141.056,
   "end": 149.221,
   "text": "You saw it in yesterday's feedback example, too. Tier 3 said the indicators were stale, but the section on the actor's techniques led to a finding."
  },
  {
   "start": 149.921,
   "end": 160.339,
   "text": "Now, that doesn't make indicators of compromise worthless. They're fast to deploy, almost never a false positive when they're correct, and great for scoping."
  },
  {
   "start": 160.689,
   "end": 167.651,
   "text": "Block the recent, specific ones. Use the older ones for retrospective searches back through your stored logs."
  },
  {
   "start": 168.001,
   "end": 177.136,
   "text": "The actor's techniques are what you hunt. You look for the behavior itself, and a good hunt becomes a detection that survives the attacker's next tool swap."
  },
  {
   "start": 177.486,
   "end": 184.56,
   "text": "So if an advisory's addresses are months old, but it describes how the actor sets up persistence, you hunt for that persistence."
  },
  {
   "start": 184.91,
   "end": 191.294,
   "text": "Go ahead and block the old addresses too, it's cheap. It just shouldn't be your main response."
  },
  {
   "start": 191.994,
   "end": 194.278,
   "text": "Alright, three things to take into the exam."
  },
  {
   "start": 194.628,
   "end": 201.304,
   "text": "The easiest indicator for an attacker to change is a hash value. The hardest is their tactics, techniques and procedures."
  },
  {
   "start": 201.654,
   "end": 210.21,
   "text": "Raw indicators are technical intelligence, and they go stale fast. Tactics, techniques and procedures are tactical, and they last."
  },
  {
   "start": 210.56,
   "end": 219.889,
   "text": "And when an advisory's indicators are old, the most useful part is the actor's techniques and the detection guidance, not the address list."
  },
  {
   "start": 220.239,
   "end": 229.966,
   "text": "Now head to the lab. You'll build the SLAG RIVER event, then sweep 30 days of logs for its indicators. Watch which ones still turn anything up."
  }
 ]
};
