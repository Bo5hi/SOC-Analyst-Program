window.SOC_VIDEOS = window.SOC_VIDEOS || {};
window.SOC_VIDEOS["w07d1-persistence"] = {
 "id": "w07d1-persistence",
 "title": "Windows persistence: where malware hides",
 "src": "media/video/w07d1-persistence.mp4",
 "poster": "media/video/w07d1-persistence.jpg",
 "seconds": 320,
 "cues": [
  {
   "start": 0.8,
   "end": 6.412,
   "text": "When malware wants to survive a reboot, it has to write itself somewhere Windows reads at startup."
  },
  {
   "start": 6.762,
   "end": 11.856,
   "text": "That's good news for you, because the list of those places is short, and it's well known."
  },
  {
   "start": 12.556,
   "end": 20.094,
   "text": "Persistence is any method that lets an attacker keep access across reboots, logoffs and password changes."
  },
  {
   "start": 20.444,
   "end": 29.163,
   "text": "Malware that runs once is gone after a reboot. Malware that registers itself to start every time is a long-term problem."
  },
  {
   "start": 29.513,
   "end": 36.621,
   "text": "But here's the gift. To survive, it has to write something to a place Windows reads at startup, and that list is short."
  },
  {
   "start": 36.971,
   "end": 42.621,
   "text": "So you don't need to know what the malware is. You just need to know where it hooks in."
  },
  {
   "start": 42.971,
   "end": 58.54,
   "text": "That's your job on KST-ENG-WS-007, Brian Wells's engineering desktop. The endpoint agent caught rundll32 talking to an address no other Kestrel host has ever contacted."
  },
  {
   "start": 59.24,
   "end": 61.309,
   "text": "Here are the four you'll see most."
  },
  {
   "start": 61.659,
   "end": 71.413,
   "text": "Run keys are the oldest trick and still the most common. An entry in the current user's registry hive starts when that one user logs on."
  },
  {
   "start": 71.763,
   "end": 81.483,
   "text": "An entry in the machine-wide registry hive starts for every user and needs admin rights to create. So if you find one, the attacker already had elevation."
  },
  {
   "start": 81.833,
   "end": 86.536,
   "text": "The Startup folder is the same idea. Drop a file in it, and it runs at logon."
  },
  {
   "start": 86.886,
   "end": 97.418,
   "text": "Services start at boot, before anyone logs on, usually as LocalSystem. Event 7045, a service was installed, is one of the best events you've got."
  },
  {
   "start": 97.768,
   "end": 109.392,
   "text": "Scheduled tasks can run at boot, at logon or on a timer. Attackers bury them among the real Microsoft tasks, with names that sound like maintenance."
  },
  {
   "start": 110.092,
   "end": 120.31,
   "text": "Now the stealthier ones. Windows Management Instrumentation event subscriptions live in their own repository, not in a file or a familiar registry key."
  },
  {
   "start": 120.66,
   "end": 130.636,
   "text": "They have three parts. The filter is the trigger, the consumer is what runs, and the binding ties them together. No binding, nothing fires."
  },
  {
   "start": 130.986,
   "end": 144.967,
   "text": "Winlogon: Userinit should be userinit.exe with a trailing comma, and Shell should be explorer.exe. Anything added runs at every logon."
  },
  {
   "start": 145.317,
   "end": 160.716,
   "text": "Image File Execution Options: set a Debugger on sethc.exe, the Sticky Keys program, point it at cmd.exe, and you get a system-level command prompt right from the logon screen."
  },
  {
   "start": 161.066,
   "end": 172.22,
   "text": "And Component Object Model hijacking. Windows checks the current user's registry hive before the machine-wide one, so a normal user can point a trusted program at a malicious library."
  },
  {
   "start": 172.92,
   "end": 183.798,
   "text": "So how do you check all of this? Autoruns shows every autostart location in one place. Its command-line twin, autorunsc, is what you run through live response."
  },
  {
   "start": 184.148,
   "end": 193.509,
   "text": "Turn on signature checks. Not verified means the signature is missing or invalid. The company name beside it is just text, and anyone can fake that."
  },
  {
   "start": 193.859,
   "end": 200.752,
   "text": "Now the trap. Hide Microsoft entries hides any entry whose image is Microsoft-signed."
  },
  {
   "start": 201.102,
   "end": 215.746,
   "text": "So a task running PowerShell with an encoded command, a Windows Management Instrumentation consumer running mshta, or a Debugger set to cmd.exe all vanish."
  },
  {
   "start": 216.096,
   "end": 226.834,
   "text": "Turn the filter off for tasks, Windows Management Instrumentation, image hijacks and Winlogon, and read the launch string, not just the image."
  },
  {
   "start": 227.534,
   "end": 235.467,
   "text": "Here's the order of work. Volatile first: save the process tree and network connections before anything changes."
  },
  {
   "start": 235.817,
   "end": 245.029,
   "text": "Then export every autostart entry with signatures and hashes, filters off. Start with the unverified entries and VirusTotal hits."
  },
  {
   "start": 245.379,
   "end": 255.548,
   "text": "Tie each finding to something else: a running process, a file, a connection or a log event. Two independent pieces of evidence make it solid."
  },
  {
   "start": 255.898,
   "end": 264.463,
   "text": "And don't clean up yet. Delete one Run key while three others survive, and you've told the attacker you're watching. Remove everything at once."
  },
  {
   "start": 265.163,
   "end": 267.467,
   "text": "Alright, three things for the exam."
  },
  {
   "start": 267.817,
   "end": 285.85,
   "text": "Persistence has to land in a short list of places: Run keys, the Startup folder, services, tasks, Windows Management Instrumentation, Winlogon, Image File Execution Options and Component Object Model hijacks."
  },
  {
   "start": 286.2,
   "end": 298.858,
   "text": "Event 7045 means a new service. 4698 means a new scheduled task. And Windows Management Instrumentation persistence needs a filter, a consumer and a binding."
  },
  {
   "start": 299.208,
   "end": 308.035,
   "text": "And hiding Microsoft-signed entries also hides abused tools like PowerShell and mshta. Always read the launch string."
  },
  {
   "start": 308.385,
   "end": 318.368,
   "text": "Now open the lab. Five persistence mechanisms are planted on KST-ENG-WS-007. Find all five."
  }
 ]
};
