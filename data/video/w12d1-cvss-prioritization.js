window.SOC_VIDEOS = window.SOC_VIDEOS || {};
window.SOC_VIDEOS["w12d1-cvss-prioritization"] = {
 "id": "w12d1-cvss-prioritization",
 "title": "Reading CVSS 4.0, and why severity is not risk",
 "src": "media/video/w12d1-cvss-prioritization.mp4",
 "poster": "media/video/w12d1-cvss-prioritization.jpg",
 "seconds": 319,
 "cues": [
  {
   "start": 0.8,
   "end": 7.927,
   "text": "Sunday's scan gave you 40 findings, and the tech team can patch maybe a dozen this week. So which ones go first?"
  },
  {
   "start": 8.277,
   "end": 14.106,
   "text": "Sort by the scanner's score and you'll get the order wrong. Let's see why, and what fixes it."
  },
  {
   "start": 14.806,
   "end": 19.695,
   "text": "Keep this formula in your head: risk equals likelihood times impact."
  },
  {
   "start": 20.045,
   "end": 29.717,
   "text": "The Common Vulnerability Scoring System mostly measures one thing, the technical severity of the flaw. It has no idea which server runs payroll."
  },
  {
   "start": 30.067,
   "end": 39.265,
   "text": "Last quarter, Q4-03 scored a perfect 10. But it sat on a training computer with no network connection, so it ranked priority 4."
  },
  {
   "start": 39.615,
   "end": 52.157,
   "text": "Q4-11 scored lower, 9.1. But it was on the internet, in the Known Exploited Vulnerabilities catalog, with an exploit prediction score of 0.89. That was priority 1."
  },
  {
   "start": 52.507,
   "end": 57.47,
   "text": "The scanner shouted about the 10. The real risk was the 9.1."
  },
  {
   "start": 58.17,
   "end": 66.253,
   "text": "Now, a version 4.0 vector. It always starts with the scoring system's name and version, then eleven Base metrics in a fixed order."
  },
  {
   "start": 66.603,
   "end": 76.15,
   "text": "The first five are exploitability. This one reads: over the network, low complexity, no attack requirements, no privileges, no user needed."
  },
  {
   "start": 76.5,
   "end": 85.317,
   "text": "The next three are impact on the vulnerable system itself. Here, confidentiality, integrity and availability are all high."
  },
  {
   "start": 85.667,
   "end": 91.754,
   "text": "The last three are subsequent systems, anything beyond the flawed one. Here, none."
  },
  {
   "start": 92.104,
   "end": 102.439,
   "text": "That vector is a 9.3, Base only. The matching 3.1 vector is a 9.8. So always record the version, and never compare across them."
  },
  {
   "start": 103.139,
   "end": 116.265,
   "text": "The exam loves what changed from 3.1. First, attack requirements is new. Attack requirements present means a condition the attacker can't control, like a race."
  },
  {
   "start": 116.615,
   "end": 126.815,
   "text": "User interaction now has three values. Passive is ordinary and involuntary, like just viewing a page. Active means a deliberate action."
  },
  {
   "start": 127.165,
   "end": 133.237,
   "text": "Scope is gone. The split between the vulnerable system and subsequent systems replaced it."
  },
  {
   "start": 133.587,
   "end": 142.084,
   "text": "Temporal became Threat, with only exploit maturity left. And supplemental metrics add context, but they never change the score."
  },
  {
   "start": 142.784,
   "end": 154.264,
   "text": "The severity score tells you how bad the flaw is. Now you need likelihood. The Exploit Prediction Scoring System is the probability a vulnerability gets exploited in the wild in the next 30 days."
  },
  {
   "start": 154.614,
   "end": 164.505,
   "text": "Read the percentile too. Most vulnerabilities score tiny, so an exploit prediction score of 0.08 can still beat ninety percent of them."
  },
  {
   "start": 164.855,
   "end": 177.887,
   "text": "The Known Exploited Vulnerabilities catalog, from the Cybersecurity and Infrastructure Security Agency, lists vulnerabilities with reliable evidence of exploitation. It's yes or no, and your strongest single signal."
  },
  {
   "start": 178.237,
   "end": 189.211,
   "text": "Binding Operational Directive 22-01 makes federal agencies fix catalog entries by their due dates. Kestrel isn't bound by it, but follows those dates anyway."
  },
  {
   "start": 189.561,
   "end": 196.415,
   "text": "One catch. If it's not in the catalog, that doesn't prove it's safe. It may just not be listed yet."
  },
  {
   "start": 197.115,
   "end": 204.115,
   "text": "Stakeholder-Specific Vulnerability Categorization skips the score entirely and asks four questions instead."
  },
  {
   "start": 204.465,
   "end": 211.756,
   "text": "Is it being exploited? Can an attacker automate it? Do they get total control? And how much does it hit the mission?"
  },
  {
   "start": 212.106,
   "end": 218.758,
   "text": "The answers lead to one of four outcomes: Track, Track*, Attend, or Act."
  },
  {
   "start": 219.108,
   "end": 225.848,
   "text": "Worst answer on all four means Act, right away. And every outcome comes with a reason anyone can check."
  },
  {
   "start": 226.548,
   "end": 235.48,
   "text": "Kestrel's prioritization standard pulls all of this into one rule. Risk is likelihood times impact, and that risk score maps to a priority."
  },
  {
   "start": 235.83,
   "end": 247.548,
   "text": "Likelihood starts at 5 if it's in the Known Exploited Vulnerabilities catalog. Otherwise it comes from the exploit prediction score band. Then subtract for exposure, never below 1."
  },
  {
   "start": 247.898,
   "end": 256.952,
   "text": "Impact comes from the asset's criticality, minus one if the version 3.1 Base severity score is under 7."
  },
  {
   "start": 257.302,
   "end": 265.496,
   "text": "Multiply them. A risk score of 20 or more is priority 1, all the way down to priority 4 at 4 or less."
  },
  {
   "start": 265.846,
   "end": 276.636,
   "text": "And the override: any finding in the Known Exploited Vulnerabilities catalog on an internet-facing asset is priority 1, no matter what the risk score says."
  },
  {
   "start": 277.336,
   "end": 279.558,
   "text": "Alright, three things for the exam."
  },
  {
   "start": 279.908,
   "end": 287.466,
   "text": "The Common Vulnerability Scoring System measures severity, not risk. Risk is likelihood times impact."
  },
  {
   "start": 287.816,
   "end": 299.588,
   "text": "In 4.0, attack requirements is a condition the attacker can't control, and subsequent system confidentiality, integrity and availability replaced Scope."
  },
  {
   "start": 299.938,
   "end": 308.394,
   "text": "The exploit prediction score is a probability, the Known Exploited Vulnerabilities catalog is proof of exploitation, and the decision tree gives you a decision."
  },
  {
   "start": 308.744,
   "end": 318.126,
   "text": "Now open the lab. You'll rank all 40 findings by severity score alone, then by Kestrel's prioritization standard, and see how different the lists look."
  }
 ]
};
