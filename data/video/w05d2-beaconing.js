window.SOC_VIDEOS = window.SOC_VIDEOS || {};
window.SOC_VIDEOS["w05d2-beaconing"] = {
 "id": "w05d2-beaconing",
 "title": "Beaconing: finding the check-in",
 "src": "media/video/w05d2-beaconing.mp4",
 "poster": "media/video/w05d2-beaconing.jpg",
 "seconds": 276,
 "cues": [
  {
   "start": 0.8,
   "end": 5.292,
   "text": "Let's talk about the most important pattern in network threat hunting: the beacon."
  },
  {
   "start": 5.642,
   "end": 13.052,
   "text": "You'll see what one looks like in Zeek and flow data, and how to tell it from normal software that checks in too."
  },
  {
   "start": 13.752,
   "end": 20.959,
   "text": "Most malware doesn't hold a connection open. It checks in with its command-and-control server, over and over. That's a beacon."
  },
  {
   "start": 21.309,
   "end": 29.328,
   "text": "It sleeps, wakes up, connects, and basically asks: anything for me? It gets an answer, then goes right back to sleep."
  },
  {
   "start": 29.678,
   "end": 36.467,
   "text": "That's what makes beacons so reliable. The implant has to call home to be useful, so it keeps calling, day and night."
  },
  {
   "start": 37.167,
   "end": 40.842,
   "text": "So what does a beacon look like in the logs? Five things."
  },
  {
   "start": 41.192,
   "end": 51.111,
   "text": "First, the interval. The gaps between connections cluster around one value: every minute, every five minutes, every hour. People don't browse on a timer."
  },
  {
   "start": 51.461,
   "end": 58.277,
   "text": "Second, jitter. Lots of command-and-control frameworks randomize the sleep a little, so the timing isn't exact."
  },
  {
   "start": 58.627,
   "end": 65.246,
   "text": "Third, size. A check-in with nothing new to do sends and receives almost the same number of bytes every time."
  },
  {
   "start": 65.596,
   "end": 71.308,
   "text": "One much bigger response usually means tasking: the operator sent a command or a file."
  },
  {
   "start": 71.658,
   "end": 78.766,
   "text": "Fourth, it's flat. A user's browsing follows their shift. A beacon keeps going overnight and through lunch."
  },
  {
   "start": 79.116,
   "end": 88.846,
   "text": "And fifth, few destinations: one internal host, one outside address, one port, often a domain nobody else at Kestrel looks up."
  },
  {
   "start": 89.546,
   "end": 97.207,
   "text": "Say the sleep is 300 seconds with ten percent jitter. The gaps land between about 270 and 330 seconds."
  },
  {
   "start": 97.557,
   "end": 103.001,
   "text": "Jitter widens the spread, but the center stays put. You still get a tight cluster."
  },
  {
   "start": 103.351,
   "end": 116.373,
   "text": "Here's an example from an earlier hunt. One internal host, one outside address. The first four gaps are 928, 858, 923 and 882 seconds."
  },
  {
   "start": 116.723,
   "end": 128.159,
   "text": "Four gaps aren't enough, so you do the whole day. Across 95 gaps, the median's about 900 seconds, and every gap falls between 810 and 990."
  },
  {
   "start": 128.509,
   "end": 133.828,
   "text": "That's a 15-minute sleep with about ten percent jitter. The randomness didn't hide a thing."
  },
  {
   "start": 134.528,
   "end": 144.259,
   "text": "To find one by hand in conn.log, group by source and destination, and keep the pairs with dozens of connections or more."
  },
  {
   "start": 144.609,
   "end": 151.078,
   "text": "Pick a candidate, sort its connections by time, and work out the gap between each one and the one before."
  },
  {
   "start": 151.428,
   "end": 160.45,
   "text": "Use the median gap, not the average, because one long outage drags the average. Then measure the spread with the median absolute deviation."
  },
  {
   "start": 160.8,
   "end": 167.655,
   "text": "Next, find the most common byte count. Then check the hours. Is there a connection in every hour of the day?"
  },
  {
   "start": 168.005,
   "end": 176.102,
   "text": "Finally, pivot a few connection identifiers into Zeek's encryption log and domain lookup log to get the server name and the certificate."
  },
  {
   "start": 176.452,
   "end": 185.583,
   "text": "No Zeek sensor? Flow records still have times, addresses and bytes, but no server name. And sampled flow can miss a beacon completely."
  },
  {
   "start": 186.283,
   "end": 196.51,
   "text": "Now the catch. Lots of legitimate software beacons too: endpoint detection and response agents, update checks, time sync, mail and chat clients."
  },
  {
   "start": 196.86,
   "end": 205.122,
   "text": "So you use context. If every managed host does it, that's fleet software. If it's one or two hosts, look closer."
  },
  {
   "start": 205.472,
   "end": 213.309,
   "text": "Who owns the destination? A vendor on the approved software list is a good sign. Unknown or newly registered is not."
  },
  {
   "start": 213.659,
   "end": 222.674,
   "text": "Real telemetry sizes change with how much there is to report. A quiet malware check-in is nearly identical every time."
  },
  {
   "start": 223.024,
   "end": 234.619,
   "text": "And check the encryption details. A valid certificate and a known fingerprint lean benign. A self-signed certificate or a rare JA3 or JA4 fingerprint doesn't."
  },
  {
   "start": 234.969,
   "end": 240.599,
   "text": "Once you confirm a benign one, document it and allowlist it, so the next hunt starts cleaner."
  },
  {
   "start": 241.299,
   "end": 243.124,
   "text": "Alright, three things for the exam."
  },
  {
   "start": 243.474,
   "end": 253.434,
   "text": "One host, the same outside address, regular intervals, similar small payloads, even after hours. That's beaconing to a command-and-control server."
  },
  {
   "start": 253.784,
   "end": 258.198,
   "text": "Jitter makes the timing messier, but the median gap still gives away the sleep."
  },
  {
   "start": 258.548,
   "end": 265.988,
   "text": "And if the same pattern shows up on every managed endpoint, going to a known vendor, it's an agent heartbeat, not an attack."
  },
  {
   "start": 266.338,
   "end": 274.405,
   "text": "Now open the lab: 24 hours of Plant 1 traffic, and one question. Is any host beaconing?"
  }
 ]
};
