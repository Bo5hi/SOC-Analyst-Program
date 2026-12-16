window.SOC_VIDEOS = window.SOC_VIDEOS || {};
window.SOC_VIDEOS["w13d2-volatility-memory"] = {
 "id": "w13d2-volatility-memory",
 "title": "Order of volatility, chain of custody and memory forensics",
 "src": "media/video/w13d2-volatility-memory.mp4",
 "poster": "media/video/w13d2-volatility-memory.jpg",
 "seconds": 257,
 "cues": [
  {
   "start": 0.8,
   "end": 6.465,
   "text": "Forensics asks two questions. What exactly happened, and can you prove it?"
  },
  {
   "start": 6.815,
   "end": 12.155,
   "text": "You may never testify in court. But handle every piece of evidence as if you will."
  },
  {
   "start": 12.855,
   "end": 21.55,
   "text": "RFC 3227 gives you the rule: collect from the most volatile evidence to the least, because volatile evidence disappears first."
  },
  {
   "start": 21.9,
   "end": 30.475,
   "text": "At the top, registers and cache. Then the routing table, ARP cache, process table, kernel statistics, and memory."
  },
  {
   "start": 30.825,
   "end": 36.475,
   "text": "Then temporary file systems, then disk, then remote logging and monitoring data."
  },
  {
   "start": 36.825,
   "end": 42.37,
   "text": "Last come physical configuration and network topology, and finally archival media."
  },
  {
   "start": 43.07,
   "end": 52.94,
   "text": "In practice you can't capture CPU registers. So for a SOC analyst, memory comes first, with its running processes and network connections."
  },
  {
   "start": 53.29,
   "end": 63.89,
   "text": "Then fast-changing disk artifacts, a full disk image, and remote logs. Those are usually safe in the SIEM, but check retention. Backups go last."
  },
  {
   "start": 64.24,
   "end": 71.29,
   "text": "While you work, use your own trusted tools, change as little as you can, and write down every action with the time."
  },
  {
   "start": 71.64,
   "end": 79.13,
   "text": "And don't shut it down early. Power off and memory's gone, and an encrypted disk without its recovery key is just noise."
  },
  {
   "start": 79.83,
   "end": 88.945,
   "text": "Next, chain of custody. It's the unbroken record of who had the evidence, when, where, and why, from collection to final disposition."
  },
  {
   "start": 89.295,
   "end": 97.12,
   "text": "The transfer log reads like a relay. Whoever receives it in one row releases it in the next, and the times always move forward."
  },
  {
   "start": 97.47,
   "end": 106.395,
   "text": "A missing signature, a gap, or a time that goes backwards is a break. Explain it in writing, or the evidence may be excluded or given less weight."
  },
  {
   "start": 107.095,
   "end": 116.985,
   "text": "Hashing is how you prove nothing changed. Hash at acquisition, at every transfer, and before analysis. Matching values mean untouched evidence."
  },
  {
   "start": 117.335,
   "end": 126.9,
   "text": "Here's a check that catches real mistakes: count the characters. SHA-256 is 64. If you see 40, that's really SHA-1."
  },
  {
   "start": 127.25,
   "end": 135.115,
   "text": "Just plugging a disk into Windows can change it. So physical drives go through a write blocker, which allows reads and blocks writes."
  },
  {
   "start": 135.465,
   "end": 145.29,
   "text": "You analyze a verified copy, never the original. And once there's a legal hold, destroying relevant evidence, even by accident, is spoliation."
  },
  {
   "start": 145.99,
   "end": 150.985,
   "text": "So why does memory go first? Because some evidence only lives in RAM."
  },
  {
   "start": 151.335,
   "end": 161.065,
   "text": "Running processes, and ones that just exited. Network connections. Decrypted strings, command history, and sometimes encryption keys."
  },
  {
   "start": 161.415,
   "end": 167.67,
   "text": "And the big one: injected code that never touched the disk. A disk image will never show you that."
  },
  {
   "start": 168.02,
   "end": 175.22,
   "text": "When you capture, write to external media, note that your own tool shows up as a process, and hash the image right away."
  },
  {
   "start": 175.92,
   "end": 182.445,
   "text": "Volatility 3 is the open-source standard for reading a memory image. Start with the process view."
  },
  {
   "start": 182.795,
   "end": 191.515,
   "text": "pstree shows who started what. psscan finds exited or hidden processes. netscan ties each connection to a PID."
  },
  {
   "start": 191.865,
   "end": 201.365,
   "text": "Then compare against normal. A real svchost is started by services.exe, runs with a -k argument, and lives in System32."
  },
  {
   "start": 201.715,
   "end": 205.925,
   "text": "One that breaks those rules is a classic sign of process hollowing."
  },
  {
   "start": 206.275,
   "end": 215.16,
   "text": "malfind flags memory that's executable, writable and not backed by a file. An MZ header there means a whole program was written into memory."
  },
  {
   "start": 215.51,
   "end": 222.785,
   "text": "Browsers' just-in-time compilers do that legitimately, though. So confirm with a second view before you escalate."
  },
  {
   "start": 223.485,
   "end": 226.42,
   "text": "Alright, three things for the exam."
  },
  {
   "start": 226.77,
   "end": 233.575,
   "text": "Collect the most volatile first: memory before disk, disk before remote logs, and archives last."
  },
  {
   "start": 233.925,
   "end": 241.665,
   "text": "Custody has to be unbroken, and hashes prove nothing changed. SHA-256 is always 64 characters."
  },
  {
   "start": 242.015,
   "end": 248.475,
   "text": "And memory holds what disk can't: live processes, network connections, and injected code."
  },
  {
   "start": 248.825,
   "end": 256.11,
   "text": "Now head to the lab. You'll audit a custody log for errors, then hunt down an injected process with Volatility."
  }
 ]
};
