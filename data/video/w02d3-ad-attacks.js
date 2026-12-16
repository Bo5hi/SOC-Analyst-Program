window.SOC_VIDEOS = window.SOC_VIDEOS || {};
window.SOC_VIDEOS["w02d3-ad-attacks"] = {
 "id": "w02d3-ad-attacks",
 "title": "Active Directory attacks: Kerberos, roasting and forged tickets",
 "src": "media/video/w02d3-ad-attacks.mp4",
 "poster": "media/video/w02d3-ad-attacks.jpg",
 "seconds": 323,
 "cues": [
  {
   "start": 0.8,
   "end": 7.39,
   "text": "If an attacker owns Active Directory, they own every account, every server, and every workstation joined to it."
  },
  {
   "start": 7.74,
   "end": 14.515,
   "text": "So let's walk through how Kerberos works, and then what each big attack looks like in the domain controller logs."
  },
  {
   "start": 15.215,
   "end": 25.717,
   "text": "Kerberos is a conversation. First, the user's computer asks the domain controller's Key Distribution Center for a ticket-granting ticket, and proves it knows the password."
  },
  {
   "start": 26.067,
   "end": 39.029,
   "text": "If that proof is good, it gets the ticket-granting ticket, encrypted with the krbtgt account's key. That's a 4768. A bad password logs a 4771."
  },
  {
   "start": 39.379,
   "end": 46.151,
   "text": "To reach a service, the user shows the ticket-granting ticket and names the service by its service principal name."
  },
  {
   "start": 46.501,
   "end": 55.26,
   "text": "The domain controller sends back a service ticket, encrypted with the key of the account that owns that service name. That's a 4769."
  },
  {
   "start": 55.61,
   "end": 61.311,
   "text": "Then the user hands that ticket to the server, and the server logs a 4624."
  },
  {
   "start": 61.661,
   "end": 74.47,
   "text": "Two facts drive the attacks. Any user can ask for a ticket to any service, and a domain controller trusts any ticket-granting ticket it can decrypt with the krbtgt key."
  },
  {
   "start": 75.17,
   "end": 83.717,
   "text": "First, password spraying. One or two common passwords, tried against many accounts, slowly enough to stay under the lockout threshold."
  },
  {
   "start": 84.067,
   "end": 101.455,
   "text": "On the domain controllers, that's a pile of 4771s with code 0x18 from one source address, each against a different account. Made-up names show as 4768 with 0x6."
  },
  {
   "start": 101.805,
   "end": 112.518,
   "text": "Then, somewhere in the middle, there's a 4768 with status zero from that same address. That's the account the attacker now owns."
  },
  {
   "start": 112.868,
   "end": 118.58,
   "text": "Compare that to a user with a typo: one account, a few tries, from their own workstation."
  },
  {
   "start": 119.28,
   "end": 126.325,
   "text": "Next, Kerberoasting. Any user can ask for a service ticket to any service principal name."
  },
  {
   "start": 126.675,
   "end": 138.8,
   "text": "If that service name belongs to a user account like svc_sql, the ticket's encrypted with a key from a human-chosen password. So they crack it offline."
  },
  {
   "start": 139.15,
   "end": 153.023,
   "text": "In the logs, it's one account requesting 4769s for several service accounts within seconds, usually with 0x17, an old, weak encryption type, because it cracks faster."
  },
  {
   "start": 153.373,
   "end": 165.899,
   "text": "Watch the noise, though. At Kestrel, svc_erp gets weakly encrypted tickets all day. That's many users asking for one service, not one user asking for many."
  },
  {
   "start": 166.249,
   "end": 173.913,
   "text": "The fix is long random passwords, or group managed service accounts, which rotate a 120-character password for you."
  },
  {
   "start": 174.613,
   "end": 187.046,
   "text": "Now the big one. DCSync means an account asks a domain controller for password hashes, exactly the way another domain controller replicates."
  },
  {
   "start": 187.396,
   "end": 195.286,
   "text": "The tell is a 4662 with the replication rights identifiers, and a subject that isn't a domain controller's computer account."
  },
  {
   "start": 195.636,
   "end": 205.565,
   "text": "If they pull the krbtgt hash, they can forge their own ticket-granting ticket for any user, completely offline. That's a golden ticket."
  },
  {
   "start": 205.915,
   "end": 218.59,
   "text": "The domain controller never issued it, so there's no 4768. You see 4769s with no matching 4768 on either domain controller within the ticket's lifetime."
  },
  {
   "start": 218.94,
   "end": 230.97,
   "text": "The fix: reset the krbtgt password twice, with replication in between, because Active Directory keeps both the current and the previous key."
  },
  {
   "start": 231.67,
   "end": 246.381,
   "text": "Two more. AS-REP roasting, or roasting the sign-in reply, hits accounts with pre-authentication turned off. The domain controller hands a password-encrypted reply to anyone who asks."
  },
  {
   "start": 246.731,
   "end": 253.83,
   "text": "Look for a 4768 with PreAuthType zero, usually with that old, weak encryption type."
  },
  {
   "start": 254.18,
   "end": 265.483,
   "text": "Pass-the-hash skips cracking altogether. The older, non-Kerberos sign-in only needs the password's hash, so a stolen hash works just like the password."
  },
  {
   "start": 265.833,
   "end": 278.58,
   "text": "On the target, it's a 4624, type 3, using that older sign-in, from a host that account never uses. On the source, Mimikatz leaves a type 9 logon."
  },
  {
   "start": 278.93,
   "end": 287.206,
   "text": "Careful, though. Type 9 also comes from a legitimate runas with netonly, so check the process and the user."
  },
  {
   "start": 287.906,
   "end": 290.741,
   "text": "Alright, three things to take into the exam."
  },
  {
   "start": 291.091,
   "end": 296.586,
   "text": "One source, many accounts, one try each: that's password spraying."
  },
  {
   "start": 296.936,
   "end": 303.555,
   "text": "One user, many weakly encrypted service tickets in a few seconds: that's Kerberoasting."
  },
  {
   "start": 303.905,
   "end": 313.152,
   "text": "Service tickets with no ticket-granting ticket ever issued point to a golden ticket, and the fix is resetting krbtgt twice."
  },
  {
   "start": 313.502,
   "end": 321.851,
   "text": "Now open the lab, Hunt the domain controller logs, and find the spray, the roast, the replication and the forged ticket yourself."
  }
 ]
};
