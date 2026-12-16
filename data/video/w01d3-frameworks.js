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
   "end": 58.43,
   "text": "And a procedure is what one real group actually did, like spraying one password at the VPN portal."
  },
  {
   "start": 58.78,
   "end": 66.331,
   "text": "Use it to map alerts, compare yourself against a threat group, and measure what the SOC can actually detect."
  },
  {
   "start": 67.031,
   "end": 75.845,
   "text": "Next, the Lockheed Martin Cyber Kill Chain, from 2011. It splits an intrusion into seven stages, in order."
  },
  {
   "start": 76.195,
   "end": 83.952,
   "text": "The idea comes from military targeting. The attacker has to finish every stage, so you only have to break one link."
  },
  {
   "start": 84.302,
   "end": 90.989,
   "text": "So it answers one question: where did we stop them? A phishing email blocked at the gateway was stopped at Delivery."
  },
  {
   "start": 91.339,
   "end": 98.074,
   "text": "Ransomware caught while it's encrypting was stopped too, but barely, at Actions on Objectives."
  },
  {
   "start": 98.424,
   "end": 108.519,
   "text": "Its weakness: it's built around malware coming in from outside. It fits poorly for insiders, or an attacker who just logs in with a stolen password."
  },
  {
   "start": 109.219,
   "end": 116.437,
   "text": "Third, the Diamond Model of Intrusion Analysis. It describes every intrusion event with four connected points."
  },
  {
   "start": 116.787,
   "end": 124.946,
   "text": "Adversary is who's behind it. Capability is what they used: malware, an exploit, even a stolen password."
  },
  {
   "start": 125.296,
   "end": 134.159,
   "text": "Infrastructure is what they used to deliver and control it, like IP addresses and domains. Victim is who or what they targeted."
  },
  {
   "start": 134.509,
   "end": 142.715,
   "text": "The real value is pivoting. Start from the one point you know, say a command-and-control domain. That's infrastructure."
  },
  {
   "start": 143.065,
   "end": 149.135,
   "text": "Search DNS for other Kestrel hosts that resolved it, and you've found more victims."
  },
  {
   "start": 149.485,
   "end": 158.616,
   "text": "Look up the malware that talks to it, and that's capability. Read intel on who runs that malware, and you've reached the adversary."
  },
  {
   "start": 158.966,
   "end": 166.633,
   "text": "Link events in order like that and you get an activity thread. That's how separate alerts become one incident."
  },
  {
   "start": 167.333,
   "end": 177.43,
   "text": "Here's one intrusion. A clerk opens a macro document, a loader beacons out, and a week later drawings get copied off a file server."
  },
  {
   "start": 177.78,
   "end": 185.364,
   "text": "ATT&CK turns that into technique IDs, so detection engineering knows exactly which behaviors need rules."
  },
  {
   "start": 185.714,
   "end": 193.052,
   "text": "The Kill Chain tells leadership: we could've stopped it at Delivery, and we didn't stop it until Actions on Objectives."
  },
  {
   "start": 193.402,
   "end": 202.24,
   "text": "The Diamond Model tells threat intel where to pivot: who else got mail from that lookalike domain, and who else talks to that IP?"
  },
  {
   "start": 202.59,
   "end": 212.345,
   "text": "So in a real incident report, ATT&CK goes in the technical timeline, the Kill Chain in the executive summary, and the Diamond Model in the intel section."
  },
  {
   "start": 213.045,
   "end": 217.92,
   "text": "So how does an exam question tell you which one it wants? Look for the clue words."
  },
  {
   "start": 218.27,
   "end": 225.196,
   "text": "If it talks about tactics, techniques, T-numbers or detection coverage, that's ATT&CK."
  },
  {
   "start": 225.546,
   "end": 231.828,
   "text": "If it's about stages, order, or how early the attack could've been stopped, that's the Kill Chain."
  },
  {
   "start": 232.178,
   "end": 238.153,
   "text": "If you see adversary, infrastructure, victim, or the word pivot, that's the Diamond Model."
  },
  {
   "start": 238.503,
   "end": 245.789,
   "text": "And a long intrusion that moves around inside the network over and over? Think Unified Kill Chain."
  },
  {
   "start": 246.489,
   "end": 248.532,
   "text": "Three things to take into the exam."
  },
  {
   "start": 248.882,
   "end": 258.409,
   "text": "In ATT&CK, the goal is a tactic, how they did it is a technique, and what one named group did is a procedure."
  },
  {
   "start": 258.759,
   "end": 264.703,
   "text": "The Kill Chain is seven stages in order, and it shows where an attack was stopped, or could have been."
  },
  {
   "start": 265.053,
   "end": 271.649,
   "text": "The Diamond Model is four vertices, and you pivot from the one you know to find the others."
  },
  {
   "start": 271.999,
   "end": 281.307,
   "text": "Now open the lab, the ATT&CK coverage layer, and measure how much of Slatewing's playbook Kestrel can actually detect."
  }
 ]
};
