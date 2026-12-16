window.SOC_VIDEOS = window.SOC_VIDEOS || {};
window.SOC_VIDEOS["w12d1-cvss-prioritization"] = {
 "id": "w12d1-cvss-prioritization",
 "title": "Reading CVSS 4.0, and why severity is not risk",
 "src": "media/video/w12d1-cvss-prioritization.mp4",
 "poster": "media/video/w12d1-cvss-prioritization.jpg",
 "seconds": 283,
 "cues": [
  {
   "start": 0.8,
   "end": 8.135,
   "text": "Sunday's scan gave you 40 findings, and IT can patch maybe a dozen this week. So which ones go first?"
  },
  {
   "start": 8.485,
   "end": 14.41,
   "text": "Sort by the scanner's score and you'll get the order wrong. Let's see why, and what fixes it."
  },
  {
   "start": 15.11,
   "end": 19.84,
   "text": "Keep this formula in your head: risk equals likelihood times impact."
  },
  {
   "start": 20.19,
   "end": 27.945,
   "text": "CVSS mostly measures one thing, the technical severity of the flaw. It has no idea which server runs payroll."
  },
  {
   "start": 28.295,
   "end": 37.725,
   "text": "Last quarter, Q4-03 scored a perfect 10. But it sat on a training PC with no network connection, so it ranked P4."
  },
  {
   "start": 38.075,
   "end": 49.095,
   "text": "Q4-11 scored lower, 9.1. But it was on the internet, listed in KEV, with an EPSS of 0.89. That was the P1."
  },
  {
   "start": 49.445,
   "end": 54.135,
   "text": "The scanner shouted about the 10. The real risk was the 9.1."
  },
  {
   "start": 54.835,
   "end": 63.245,
   "text": "Now, a 4.0 vector. It always starts with CVSS 4.0, then eleven Base metrics in a fixed order."
  },
  {
   "start": 63.595,
   "end": 73.81,
   "text": "The first five are exploitability. This one reads: over the network, low complexity, no attack requirements, no privileges, no user needed."
  },
  {
   "start": 74.16,
   "end": 82.47,
   "text": "The next three are impact on the vulnerable system itself. Here, confidentiality, integrity and availability are all high."
  },
  {
   "start": 82.82,
   "end": 88.82,
   "text": "The last three are subsequent systems, anything beyond the flawed one. Here, none."
  },
  {
   "start": 89.17,
   "end": 99.43,
   "text": "That vector is a 9.3, Base only. The matching 3.1 vector is a 9.8. So always record the version, and never compare across them."
  },
  {
   "start": 100.13,
   "end": 110.805,
   "text": "The exam loves what changed from 3.1. First, attack requirements is new. AT:P means a condition the attacker can't control, like a race."
  },
  {
   "start": 111.155,
   "end": 120.6,
   "text": "User interaction now has three values. Passive is ordinary and involuntary, like just viewing a page. Active means a deliberate action."
  },
  {
   "start": 120.95,
   "end": 126.87,
   "text": "Scope is gone. The split between the vulnerable system and subsequent systems replaced it."
  },
  {
   "start": 127.22,
   "end": 135.745,
   "text": "Temporal became Threat, with only exploit maturity left. And supplemental metrics add context, but they never change the score."
  },
  {
   "start": 136.445,
   "end": 146.21,
   "text": "CVSS gives you severity. Now you need likelihood. EPSS is the probability a CVE gets exploited in the wild in the next 30 days."
  },
  {
   "start": 146.56,
   "end": 155.185,
   "text": "Read the percentile too. Most CVEs score tiny, so an EPSS of 0.08 can still beat ninety percent of them."
  },
  {
   "start": 155.535,
   "end": 164.405,
   "text": "KEV is CISA's catalog of vulnerabilities with reliable evidence of exploitation. It's yes or no, and it's your strongest single signal."
  },
  {
   "start": 164.755,
   "end": 174.04,
   "text": "BOD 22-01 makes federal agencies fix KEV entries by their due dates. Kestrel isn't bound by it, but follows those dates anyway."
  },
  {
   "start": 174.39,
   "end": 181.33,
   "text": "One catch. If it's not in KEV, that doesn't prove it's safe. It may just not be listed yet."
  },
  {
   "start": 182.03,
   "end": 186.75,
   "text": "SSVC skips the score entirely and asks four questions instead."
  },
  {
   "start": 187.1,
   "end": 195.025,
   "text": "Is it being exploited? Can an attacker automate it? Do they get total control? And how much does it hit the mission?"
  },
  {
   "start": 195.375,
   "end": 201.525,
   "text": "The answers lead to one of four outcomes: Track, Track*, Attend, or Act."
  },
  {
   "start": 201.875,
   "end": 208.56,
   "text": "Worst answer on all four means Act, right away. And every outcome comes with a reason anyone can check."
  },
  {
   "start": 209.26,
   "end": 217.77,
   "text": "Kestrel pulls all of this into one rule, VM-STD-04. Risk is likelihood times impact, and R maps to a priority."
  },
  {
   "start": 218.12,
   "end": 227.015,
   "text": "Likelihood starts at 5 if it's in KEV, otherwise it comes from the EPSS band. Then subtract for exposure, but never below 1."
  },
  {
   "start": 227.365,
   "end": 234.4,
   "text": "Impact comes from the asset's criticality, minus one if the CVSS 3.1 Base score is under 7."
  },
  {
   "start": 234.75,
   "end": 241.19,
   "text": "Multiply them. An R of 20 or more is P1, all the way down to P4 at 4 or less."
  },
  {
   "start": 241.54,
   "end": 247.88,
   "text": "And the override: any KEV finding on an internet-facing asset is P1, no matter what R says."
  },
  {
   "start": 248.58,
   "end": 251.515,
   "text": "Alright, three things for the exam."
  },
  {
   "start": 251.865,
   "end": 257.765,
   "text": "CVSS measures severity, not risk. Risk is likelihood times impact."
  },
  {
   "start": 258.115,
   "end": 265.415,
   "text": "In 4.0, AT is a condition the attacker can't control, and SC, SI and SA replaced Scope."
  },
  {
   "start": 265.765,
   "end": 272.335,
   "text": "EPSS is a probability, KEV is proof of exploitation, and SSVC gives you a decision."
  },
  {
   "start": 272.685,
   "end": 281.885,
   "text": "Now open the lab. You'll rank all 40 findings by CVSS alone, then by VM-STD-04, and see how different the lists look."
  }
 ]
};
