window.SOC_VIDEOS = window.SOC_VIDEOS || {};
window.SOC_VIDEOS["w07d1-persistence"] = {
 "id": "w07d1-persistence",
 "title": "Windows persistence: where malware hides",
 "src": "media/video/w07d1-persistence.mp4",
 "poster": "media/video/w07d1-persistence.jpg",
 "seconds": 281,
 "cues": [
  {
   "start": 0.8,
   "end": 6.55,
   "text": "When malware wants to survive a reboot, it has to write itself somewhere Windows reads at startup."
  },
  {
   "start": 6.9,
   "end": 12.345,
   "text": "That's good news for you, because the list of those places is short, and it's well known."
  },
  {
   "start": 13.045,
   "end": 20.07,
   "text": "Persistence is any method that lets an attacker keep access across reboots, logoffs and password changes."
  },
  {
   "start": 20.42,
   "end": 27.775,
   "text": "Malware that runs once is gone after a reboot. Malware that registers itself to start every time is a long-term problem."
  },
  {
   "start": 28.125,
   "end": 35.635,
   "text": "But here's the gift. To survive, it has to write something to a place Windows reads at startup, and that list is short."
  },
  {
   "start": 35.985,
   "end": 41.11,
   "text": "So you don't need to know what the malware is. You just need to know where it hooks in."
  },
  {
   "start": 41.46,
   "end": 55.22,
   "text": "That's your job on KST-ENG-WS-007, Brian Wells's engineering desktop. The EDR caught rundll32 talking to an IP no other Kestrel host has ever contacted."
  },
  {
   "start": 55.92,
   "end": 58.3,
   "text": "Here are the four you'll see most."
  },
  {
   "start": 58.65,
   "end": 65.735,
   "text": "Run keys are the oldest trick and still the most common. An HKCU entry starts when that one user logs on."
  },
  {
   "start": 66.085,
   "end": 74.63,
   "text": "An HKLM entry starts for every user and needs admin rights to create. So if you find one, the attacker already had elevation."
  },
  {
   "start": 74.98,
   "end": 80.65,
   "text": "The Startup folder is the same idea. Drop a file in it, and it runs at logon."
  },
  {
   "start": 81,
   "end": 91.71,
   "text": "Services start at boot, before anyone logs on, usually as LocalSystem. Event 7045, a service was installed, is one of the best events you've got."
  },
  {
   "start": 92.06,
   "end": 101.785,
   "text": "Scheduled tasks can run at boot, at logon or on a timer. Attackers bury them among the real Microsoft tasks, with names that sound like maintenance."
  },
  {
   "start": 102.485,
   "end": 111.54,
   "text": "Now the stealthier ones. WMI event subscriptions live in the WMI repository, not in a file or a familiar registry key."
  },
  {
   "start": 111.89,
   "end": 121.445,
   "text": "They have three parts. The filter is the trigger, the consumer is what runs, and the binding ties them together. No binding, nothing fires."
  },
  {
   "start": 121.795,
   "end": 131.615,
   "text": "Winlogon: Userinit should be userinit.exe with a trailing comma, and Shell should be explorer.exe. Anything added runs at every logon."
  },
  {
   "start": 131.965,
   "end": 142.34,
   "text": "IFEO: set a Debugger on sethc.exe, the Sticky Keys program, point it at cmd.exe, and you get a SYSTEM prompt right from the logon screen."
  },
  {
   "start": 142.69,
   "end": 152.745,
   "text": "And COM hijacking. Windows checks HKCU before HKLM for COM objects, so a normal user can point a trusted program at a malicious DLL."
  },
  {
   "start": 153.445,
   "end": 164.51,
   "text": "So how do you check all of this? Autoruns shows every autostart location in one place. Its command-line twin, autorunsc, is what you run through live response."
  },
  {
   "start": 164.86,
   "end": 174.655,
   "text": "Turn on signature checks. Not verified means the signature is missing or invalid. The company name beside it is just text, and anyone can fake that."
  },
  {
   "start": 175.005,
   "end": 181.075,
   "text": "Now the trap. Hide Microsoft entries hides any entry whose image is Microsoft-signed."
  },
  {
   "start": 181.425,
   "end": 191.24,
   "text": "So a task running PowerShell with an encoded command, a WMI consumer running mshta, or a Debugger set to cmd.exe all vanish."
  },
  {
   "start": 191.59,
   "end": 199.745,
   "text": "Turn the filter off for tasks, WMI, image hijacks and Winlogon, and read the launch string, not just the image."
  },
  {
   "start": 200.445,
   "end": 207.81,
   "text": "Here's the order of work. Volatile first: save the process tree and network connections before anything changes."
  },
  {
   "start": 208.16,
   "end": 217.01,
   "text": "Then export every autostart entry with signatures and hashes, filters off. Start with the unverified entries and VirusTotal hits."
  },
  {
   "start": 217.36,
   "end": 226.715,
   "text": "Tie each finding to something else: a running process, a file, a connection or a log event. Two independent pieces of evidence make it solid."
  },
  {
   "start": 227.065,
   "end": 236.105,
   "text": "And don't clean up yet. Delete one Run key while three others survive, and you've told the attacker you're watching. Remove everything at once."
  },
  {
   "start": 236.805,
   "end": 239.74,
   "text": "Alright, three things for the exam."
  },
  {
   "start": 240.09,
   "end": 251.16,
   "text": "Persistence has to land in a short list of places: Run keys, the Startup folder, services, tasks, WMI, Winlogon, IFEO and COM."
  },
  {
   "start": 251.51,
   "end": 262.62,
   "text": "Event 7045 means a new service. 4698 means a new scheduled task. And WMI persistence needs a filter, a consumer and a binding."
  },
  {
   "start": 262.97,
   "end": 270.27,
   "text": "And hiding Microsoft-signed entries also hides abused tools like PowerShell and mshta. Always read the launch string."
  },
  {
   "start": 270.62,
   "end": 279.975,
   "text": "Now open the lab. Five persistence mechanisms are planted on KST-ENG-WS-007. Find all five."
  }
 ]
};
