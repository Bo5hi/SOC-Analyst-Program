window.SOC_VIDEOS = window.SOC_VIDEOS || {};
window.SOC_VIDEOS["w13d2-volatility-memory"] = {
 "id": "w13d2-volatility-memory",
 "title": "Order of volatility, chain of custody and memory forensics",
 "src": "media/video/w13d2-volatility-memory.mp4",
 "poster": "media/video/w13d2-volatility-memory.jpg",
 "seconds": 269,
 "cues": [
  {
   "start": 0.8,
   "end": 5.969,
   "text": "Forensics asks two questions. What exactly happened, and can you prove it?"
  },
  {
   "start": 6.319,
   "end": 11.119,
   "text": "You may never testify in court. But handle every piece of evidence as if you will."
  },
  {
   "start": 11.819,
   "end": 23.366,
   "text": "Internet standard 3227, the evidence-collection guideline, gives you the rule: collect from the most volatile evidence to the least, because volatile evidence disappears first."
  },
  {
   "start": 23.716,
   "end": 32.563,
   "text": "At the top, registers and cache. Then the routing table, the address table, the process table, kernel statistics, and memory."
  },
  {
   "start": 32.913,
   "end": 39.042,
   "text": "Then temporary file systems, then disk, then remote logging and monitoring data."
  },
  {
   "start": 39.392,
   "end": 44.805,
   "text": "Last come physical configuration and network topology, and finally archival media."
  },
  {
   "start": 45.505,
   "end": 56.914,
   "text": "In practice you can't capture processor registers. So for a security operations analyst, memory comes first, with its running processes and network connections."
  },
  {
   "start": 57.264,
   "end": 68.799,
   "text": "Then fast-changing disk artifacts, a full disk image, and remote logs. Those are usually safe in the central log system, but check retention. Backups go last."
  },
  {
   "start": 69.149,
   "end": 76.073,
   "text": "While you work, use your own trusted tools, change as little as you can, and write down every action with the time."
  },
  {
   "start": 76.423,
   "end": 83.669,
   "text": "And don't shut it down early. Power off and memory's gone, and an encrypted disk without its recovery key is just noise."
  },
  {
   "start": 84.369,
   "end": 93.966,
   "text": "Next, chain of custody. It's the unbroken record of who had the evidence, when, where, and why, from collection to final disposition."
  },
  {
   "start": 94.316,
   "end": 102.97,
   "text": "The transfer log reads like a relay. Whoever receives it in one row releases it in the next, and the times always move forward."
  },
  {
   "start": 103.32,
   "end": 112.965,
   "text": "A missing signature, a gap, or a time that goes backwards is a break. Explain it in writing, or the evidence may be excluded or given less weight."
  },
  {
   "start": 113.665,
   "end": 124.095,
   "text": "Hashing is how you prove nothing changed. Hash at acquisition, at every transfer, and before analysis. Matching values mean untouched evidence."
  },
  {
   "start": 124.445,
   "end": 135.883,
   "text": "Here's a check that catches real mistakes: count the characters. A 256-bit hash is 64. If you see 40, that's really an older 160-bit hash."
  },
  {
   "start": 136.233,
   "end": 143.823,
   "text": "Just plugging a disk into Windows can change it. So physical drives go through a write blocker, which allows reads and blocks writes."
  },
  {
   "start": 144.173,
   "end": 153.822,
   "text": "You analyze a verified copy, never the original. And once there's a legal hold, destroying relevant evidence, even by accident, is spoliation."
  },
  {
   "start": 154.522,
   "end": 159.23,
   "text": "So why does memory go first? Because some evidence lives only in memory."
  },
  {
   "start": 159.58,
   "end": 169.038,
   "text": "Running processes, and ones that just exited. Network connections. Decrypted strings, command history, and sometimes encryption keys."
  },
  {
   "start": 169.388,
   "end": 175.967,
   "text": "And the big one: injected code that never touched the disk. A disk image will never show you that."
  },
  {
   "start": 176.317,
   "end": 184.542,
   "text": "When you capture, write to external media, note that your own tool shows up as a process, and hash the image right away."
  },
  {
   "start": 185.242,
   "end": 191.11,
   "text": "Volatility 3 is the open-source standard for reading a memory image. Start with the process view."
  },
  {
   "start": 191.46,
   "end": 200.984,
   "text": "pstree shows who started what. psscan finds exited or hidden processes. netscan ties each connection to a process number."
  },
  {
   "start": 201.334,
   "end": 211.766,
   "text": "Then compare against normal. A real svchost is started by services.exe, runs with a -k argument, and lives in System32."
  },
  {
   "start": 212.116,
   "end": 215.994,
   "text": "One that breaks those rules is a classic sign of process hollowing."
  },
  {
   "start": 216.344,
   "end": 226.839,
   "text": "malfind flags memory that's executable, writable and not backed by a file. If it starts with the two-letter Windows program header, a whole program was written there."
  },
  {
   "start": 227.189,
   "end": 234.568,
   "text": "Browsers' just-in-time compilers do that legitimately, though. So confirm with a second view before you escalate."
  },
  {
   "start": 235.268,
   "end": 237.6,
   "text": "Alright, three things for the exam."
  },
  {
   "start": 237.95,
   "end": 244.942,
   "text": "Collect the most volatile first: memory before disk, disk before remote logs, and archives last."
  },
  {
   "start": 245.292,
   "end": 253.296,
   "text": "Custody has to be unbroken, and hashes prove nothing changed. A 256-bit hash is always 64 characters."
  },
  {
   "start": 253.646,
   "end": 260.173,
   "text": "And memory holds what disk can't: live processes, network connections, and injected code."
  },
  {
   "start": 260.523,
   "end": 267.755,
   "text": "Now head to the lab. You'll audit a custody log for errors, then hunt down an injected process with Volatility."
  }
 ]
};
