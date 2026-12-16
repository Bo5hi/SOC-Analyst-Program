window.SOC_VIDEOS = window.SOC_VIDEOS || {};
window.SOC_VIDEOS["w02d1-windows-events"] = {
 "id": "w02d1-windows-events",
 "title": "The Windows Security log: event IDs and logon types",
 "src": "media/video/w02d1-windows-events.mp4",
 "poster": "media/video/w02d1-windows-events.jpg",
 "seconds": 313,
 "cues": [
  {
   "start": 0.8,
   "end": 10.541,
   "text": "Almost every attack on a Windows network touches an account. Somebody logs on, gets a ticket, creates a user, or starts a process."
  },
  {
   "start": 10.891,
   "end": 18.027,
   "text": "Windows writes each of those down. Learn to read them, and you can rebuild an attacker's path from the log alone."
  },
  {
   "start": 18.727,
   "end": 27.36,
   "text": "First, the Security log is written only by the Local Security Authority. Apps can't write there, so it's the most trusted log on the box."
  },
  {
   "start": 27.71,
   "end": 35.558,
   "text": "Next, always ask which machine wrote the event. The domain controller records that it checked a password or issued a ticket."
  },
  {
   "start": 35.908,
   "end": 40.729,
   "text": "The server or workstation the user actually reached records the logon itself."
  },
  {
   "start": 41.079,
   "end": 53.647,
   "text": "So a user signing in to KST-FS-01 leaves a Kerberos event on a domain controller, and a 4624 on KST-FS-01."
  },
  {
   "start": 54.347,
   "end": 63.703,
   "text": "Let's read one. This is a 4624, a successful logon, written by the file server, KST-FS-01."
  },
  {
   "start": 64.053,
   "end": 75.539,
   "text": "Check the time first. That Z means Coordinated Universal Time. Event Viewer shows it as 9:40 Central, so note which one you used."
  },
  {
   "start": 75.889,
   "end": 86.002,
   "text": "Next, two accounts. The subject is who reported the action, here the server itself. The target is who logged on: adm_jsmith."
  },
  {
   "start": 86.352,
   "end": 98.677,
   "text": "Then the logon type. Ten means Remote Desktop, coming from 10.10.40.12, which is KST-IT-WS-002."
  },
  {
   "start": 99.027,
   "end": 107.35,
   "text": "Last, the logon identifier. Everything that session does later carries the same identifier. It's the thread you pull."
  },
  {
   "start": 108.05,
   "end": 117.705,
   "text": "The logon type tells you how they got in. Three you'll see constantly: 2 is interactive at the console, 3 is network, and 10 is Remote Desktop."
  },
  {
   "start": 118.055,
   "end": 123.737,
   "text": "Type 3 is the main lateral-movement type, so always check the address it came from."
  },
  {
   "start": 124.087,
   "end": 130.417,
   "text": "Type 4 is batch, which means a scheduled task. Type 5 is a service starting under an account."
  },
  {
   "start": 130.767,
   "end": 136.753,
   "text": "Type 9, new credentials, comes from runas with netonly, and attack tools use it too."
  },
  {
   "start": 137.103,
   "end": 149.724,
   "text": "Watch this one. A failed Remote Desktop logon with Network Level Authentication usually shows up as type 3, not 10. So don't search only for 10."
  },
  {
   "start": 150.424,
   "end": 158.334,
   "text": "Now the events around a logon. 4624 is a success, and 4625 is a failure."
  },
  {
   "start": 158.684,
   "end": 166.824,
   "text": "4634 is the logoff that closes the session. 4647 means the user actively signed out."
  },
  {
   "start": 167.174,
   "end": 177.759,
   "text": "4672 lands right after a 4624 when the account holds admin-level rights. If that account shouldn't be an admin, that's a strong signal."
  },
  {
   "start": 178.109,
   "end": 186.222,
   "text": "And 4648 means someone supplied different credentials, like with runas. It shows lateral movement from the source side."
  },
  {
   "start": 186.922,
   "end": 193.738,
   "text": "When you see a 4625, a failed logon, the reason's in two fields: Status and SubStatus."
  },
  {
   "start": 194.088,
   "end": 202.93,
   "text": "A SubStatus ending in 64 means the user name doesn't exist. Lots of those from one source means user enumeration."
  },
  {
   "start": 203.28,
   "end": 207.504,
   "text": "Ending in 6A means the user's real, but the password's wrong."
  },
  {
   "start": 207.854,
   "end": 215.425,
   "text": "Ending in 234 means the account's locked out, and 72 means it's disabled, maybe a departed employee's."
  },
  {
   "start": 215.775,
   "end": 229.147,
   "text": "One catch: on a domain controller, a wrong domain password usually shows up as 4771 for Kerberos, or 4776 for the older, non-Kerberos sign-in. So check all three."
  },
  {
   "start": 229.847,
   "end": 240.316,
   "text": "A few more you need cold. 4720 is a new user account. Follow it with a 4732 that adds it to Administrators, and that's persistence."
  },
  {
   "start": 240.666,
   "end": 253.663,
   "text": "Group adds split by scope. 4732 is a local group, 4728 is a global group like Domain Admins, and 4756 is universal, like Enterprise Admins."
  },
  {
   "start": 254.013,
   "end": 260.401,
   "text": "4740 is a lockout, and its Caller Computer Name tells you where the bad attempts came from."
  },
  {
   "start": 260.751,
   "end": 266.857,
   "text": "4688 is a new process, and you only get the command line if that policy is turned on."
  },
  {
   "start": 267.207,
   "end": 276.167,
   "text": "And 1102 means the Security log was cleared. Someone's covering tracks, and the copy in your central log system is all that's left."
  },
  {
   "start": 276.867,
   "end": 278.534,
   "text": "Three things for the exam."
  },
  {
   "start": 278.884,
   "end": 286.836,
   "text": "Logon types: 2 is the console, 3 is network, 5 is a service, and 10 is Remote Desktop."
  },
  {
   "start": 287.186,
   "end": 296.79,
   "text": "In a 4625, a SubStatus ending in 64 means no such user. Ending in 6A means wrong password."
  },
  {
   "start": 297.14,
   "end": 305.784,
   "text": "And 4720 plus 4732 to Administrators is persistence, while 1102 means someone's covering their tracks."
  },
  {
   "start": 306.134,
   "end": 311.572,
   "text": "Now head to the lab, and drill these events on Monday's exports with Get-WinEvent."
  }
 ]
};
