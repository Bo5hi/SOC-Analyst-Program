window.SOC_VIDEOS = window.SOC_VIDEOS || {};
window.SOC_VIDEOS["w01d3-frameworks"] = {
 "id": "w01d3-frameworks",
 "title": "Attack frameworks: ATT&CK, the Kill Chain and the Diamond Model",
 "src": "media/video/w01d3-frameworks.mp4",
 "poster": "media/video/w01d3-frameworks.jpg",
 "seconds": 283,
 "cues": [
  {
   "start": 0.8,
   "end": 10.984,
   "text": "Today's lesson covers a lot of frameworks. Three of them come up on the exam again and again: MITRE ATT&CK, the Cyber Kill Chain, and the Diamond Model."
  },
  {
   "start": 11.334,
   "end": 20.197,
   "text": "They're not competitors. Each one answers a different question about the same attack, and the trick is spotting which question you've been asked."
  },
  {
   "start": 20.897,
   "end": 30.036,
   "text": "Start with MITRE ATT&CK. It's a free knowledge base of how real attackers behave, built from reporting on real intrusions, not theory."
  },
  {
   "start": 30.386,
   "end": 37.238,
   "text": "It's layered. A tactic is the attacker's goal, the why. Credential Access is one."
  },
  {
   "start": 37.588,
   "end": 51.523,
   "text": "A technique is how they reach that goal, like T1110, Brute Force. A sub-technique adds a dot: T1110.003 is Password Spraying."
  },
  {
   "start": 51.873,
   "end": 60.105,
   "text": "And a procedure is what one real group actually did, like spraying one password at the virtual private network login page."
  },
  {
   "start": 60.455,
   "end": 67.782,
   "text": "Use it to map alerts, compare yourself against a threat group, and measure what the security operations center can actually detect."
  },
  {
   "start": 68.482,
   "end": 77.296,
   "text": "Next, the Lockheed Martin Cyber Kill Chain, from 2011. It splits an intrusion into seven stages, in order."
  },
  {
   "start": 77.646,
   "end": 85.403,
   "text": "The idea comes from military targeting. The attacker has to finish every stage, so you only have to break one link."
  },
  {
   "start": 85.753,
   "end": 92.44,
   "text": "So it answers one question: where did we stop them? A phishing email blocked at the gateway was stopped at Delivery."
  },
  {
   "start": 92.79,
   "end": 99.525,
   "text": "Ransomware caught while it's encrypting was stopped too, but barely, at Actions on Objectives."
  },
  {
   "start": 99.875,
   "end": 109.97,
   "text": "Its weakness: it's built around malware coming in from outside. It fits poorly for insiders, or an attacker who just logs in with a stolen password."
  },
  {
   "start": 110.67,
   "end": 117.889,
   "text": "Third, the Diamond Model of Intrusion Analysis. It describes every intrusion event with four connected points."
  },
  {
   "start": 118.239,
   "end": 126.397,
   "text": "Adversary is who's behind it. Capability is what they used: malware, an exploit, even a stolen password."
  },
  {
   "start": 126.747,
   "end": 135.195,
   "text": "Infrastructure is what they used to deliver and control it, like internet addresses and domain names. Victim is who or what they targeted."
  },
  {
   "start": 135.545,
   "end": 143.751,
   "text": "The real value is pivoting. Start from the one point you know, say a command-and-control domain. That's infrastructure."
  },
  {
   "start": 144.101,
   "end": 151.219,
   "text": "Search the domain name lookup logs for other Kestrel hosts that looked it up, and you've found more victims."
  },
  {
   "start": 151.569,
   "end": 160.7,
   "text": "Look up the malware that talks to it, and that's capability. Read intel on who runs that malware, and you've reached the adversary."
  },
  {
   "start": 161.05,
   "end": 168.717,
   "text": "Link events in order like that and you get an activity thread. That's how separate alerts become one incident."
  },
  {
   "start": 169.417,
   "end": 179.514,
   "text": "Here's one intrusion. A clerk opens a macro document, a loader beacons out, and a week later drawings get copied off a file server."
  },
  {
   "start": 179.864,
   "end": 186.28,
   "text": "ATT&CK turns that into technique numbers, so detection engineering knows exactly which behaviors need rules."
  },
  {
   "start": 186.63,
   "end": 193.967,
   "text": "The Kill Chain tells leadership: we could've stopped it at Delivery, and we didn't stop it until Actions on Objectives."
  },
  {
   "start": 194.317,
   "end": 202.563,
   "text": "The Diamond Model tells threat intel where to pivot: who else got mail from that lookalike domain, and who else talks to that address?"
  },
  {
   "start": 202.913,
   "end": 212.668,
   "text": "So in a real incident report, ATT&CK goes in the technical timeline, the Kill Chain in the executive summary, and the Diamond Model in the intel section."
  },
  {
   "start": 213.368,
   "end": 218.243,
   "text": "So how does an exam question tell you which one it wants? Look for the clue words."
  },
  {
   "start": 218.593,
   "end": 225.519,
   "text": "If it talks about tactics, techniques, T-numbers or detection coverage, that's ATT&CK."
  },
  {
   "start": 225.869,
   "end": 232.151,
   "text": "If it's about stages, order, or how early the attack could've been stopped, that's the Kill Chain."
  },
  {
   "start": 232.501,
   "end": 238.476,
   "text": "If you see adversary, infrastructure, victim, or the word pivot, that's the Diamond Model."
  },
  {
   "start": 238.826,
   "end": 246.112,
   "text": "And a long intrusion that moves around inside the network over and over? Think Unified Kill Chain."
  },
  {
   "start": 246.812,
   "end": 248.856,
   "text": "Three things to take into the exam."
  },
  {
   "start": 249.206,
   "end": 258.733,
   "text": "In ATT&CK, the goal is a tactic, how they did it is a technique, and what one named group did is a procedure."
  },
  {
   "start": 259.083,
   "end": 265.027,
   "text": "The Kill Chain is seven stages in order, and it shows where an attack was stopped, or could have been."
  },
  {
   "start": 265.377,
   "end": 271.972,
   "text": "The Diamond Model is four vertices, and you pivot from the one you know to find the others."
  },
  {
   "start": 272.322,
   "end": 281.631,
   "text": "Now open the lab, the ATT&CK coverage layer, and measure how much of Slatewing's playbook Kestrel can actually detect."
  }
 ]
};
