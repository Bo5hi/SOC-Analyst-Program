window.SOC_VIDEOS = window.SOC_VIDEOS || {};
window.SOC_VIDEOS["w12d2-risk-appetite"] = {
 "id": "w12d2-risk-appetite",
 "title": "Inherent risk, residual risk and risk appetite",
 "src": "media/video/w12d2-risk-appetite.mp4",
 "poster": "media/video/w12d2-risk-appetite.jpg",
 "seconds": 203,
 "cues": [
  {
   "start": 0.8,
   "end": 9.782,
   "text": "Let's talk about three ideas that sit behind every exception you'll ever write: inherent risk, residual risk, and risk appetite."
  },
  {
   "start": 10.132,
   "end": 18.297,
   "text": "When we're done, you should be able to look at whatever risk is left after the controls, put it in the right band, and know exactly what to do with it."
  },
  {
   "start": 18.997,
   "end": 24.088,
   "text": "Let's start with inherent risk. That's the risk before any controls are in place."
  },
  {
   "start": 24.438,
   "end": 32.78,
   "text": "Think about the plant HMI on Line 3. Its vulnerable service is open to every network, and nobody's watching the port."
  },
  {
   "start": 33.13,
   "end": 37.416,
   "text": "That's your baseline. It's what the business faces if it does nothing at all."
  },
  {
   "start": 37.766,
   "end": 42.979,
   "text": "And you measure it first, because you can't tell if a control was worth the money unless you know where you started."
  },
  {
   "start": 43.679,
   "end": 48.056,
   "text": "Now, residual risk. That's what's left after the controls go in."
  },
  {
   "start": 48.406,
   "end": 53.556,
   "text": "Easy way to remember it: inherent risk, minus whatever the controls take away."
  },
  {
   "start": 53.906,
   "end": 67.942,
   "text": "So at Kestrel, only the OT jump hosts can reach the HMI, you need MFA at the VPN to get to those jump hosts, and any other connection to that port fires an alert."
  },
  {
   "start": 68.292,
   "end": 76.345,
   "text": "That's a lot smaller. But it's not gone. If an attacker takes over one of those jump hosts, they can still reach the service."
  },
  {
   "start": 76.695,
   "end": 81.199,
   "text": "Residual risk is never zero. The real question is: is it low enough?"
  },
  {
   "start": 81.899,
   "end": 88.838,
   "text": "And here's the key part. Low enough isn't your call as the analyst. Leadership sets it, and they set it in three bands."
  },
  {
   "start": 89.188,
   "end": 94.485,
   "text": "Risk appetite is how much risk the organization is willing to take on to hit its goals."
  },
  {
   "start": 94.835,
   "end": 100.722,
   "text": "Risk tolerance is risk above the appetite that they'll still accept, but only with conditions."
  },
  {
   "start": 101.072,
   "end": 107.035,
   "text": "And unacceptable risk is exactly what it sounds like. They won't take it on, for any reason."
  },
  {
   "start": 107.735,
   "end": 113.629,
   "text": "So your job is to take each residual risk, figure out which band it lands in, and act on it."
  },
  {
   "start": 113.979,
   "end": 118.272,
   "text": "If it's inside the appetite, it's accepted. You keep monitoring it."
  },
  {
   "start": 118.622,
   "end": 127.504,
   "text": "If it's in the tolerance band, it can still be accepted, but only with a signed, time-limited exception from the business owner and the CISO."
  },
  {
   "start": 127.854,
   "end": 135.801,
   "text": "If it's unacceptable, you mitigate further or avoid it altogether, and if that can't happen in time, you escalate."
  },
  {
   "start": 136.151,
   "end": 143.229,
   "text": "And notice who signs. You measure the risk and you document it. The business owner is the one who accepts it."
  },
  {
   "start": 143.929,
   "end": 147.74,
   "text": "One more thing. Every organization sets its own appetite."
  },
  {
   "start": 148.09,
   "end": 153.768,
   "text": "A bank or a hospital is sitting on sensitive data under strict regulation, so their appetite is low."
  },
  {
   "start": 154.118,
   "end": 160.264,
   "text": "A young start-up chasing growth might set a high one. They'll live with more risk to move faster."
  },
  {
   "start": 160.614,
   "end": 169.014,
   "text": "Kestrel's somewhere in between: low for anything that could stop production or expose customer data, higher for internal IT projects."
  },
  {
   "start": 169.364,
   "end": 178.467,
   "text": "So the exact same residual risk can be fine at one company and unacceptable at another. Always check the stated appetite before you decide."
  },
  {
   "start": 179.167,
   "end": 181.834,
   "text": "Alright, three things to take into the exam."
  },
  {
   "start": 182.184,
   "end": 186.424,
   "text": "Inherent risk is before controls. Residual risk is after."
  },
  {
   "start": 186.774,
   "end": 191.334,
   "text": "Appetite, tolerance, and unacceptable risk are all set by leadership."
  },
  {
   "start": 191.684,
   "end": 196.979,
   "text": "And you, the analyst, place the risk and document it. The business owner accepts it."
  },
  {
   "start": 197.329,
   "end": 201.996,
   "text": "Now head over to the lab, and you'll gather the evidence for that HMI exception yourself."
  }
 ]
};
