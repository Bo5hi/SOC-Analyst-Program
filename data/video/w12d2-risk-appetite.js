window.SOC_VIDEOS = window.SOC_VIDEOS || {};
window.SOC_VIDEOS["w12d2-risk-appetite"] = {
 "id": "w12d2-risk-appetite",
 "title": "Inherent risk, residual risk and risk appetite",
 "src": "media/video/w12d2-risk-appetite.mp4",
 "poster": "media/video/w12d2-risk-appetite.jpg",
 "seconds": 209,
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
   "end": 34.3,
   "text": "Think about the operator control screen on Line 3, the human-machine interface. Its vulnerable service is open to every network, and nobody's watching the port."
  },
  {
   "start": 34.65,
   "end": 38.937,
   "text": "That's your baseline. It's what the business faces if it does nothing at all."
  },
  {
   "start": 39.287,
   "end": 44.499,
   "text": "And you measure it first, because you can't tell if a control was worth the money unless you know where you started."
  },
  {
   "start": 45.199,
   "end": 49.923,
   "text": "Now, residual risk. That's what's left after the controls go in."
  },
  {
   "start": 50.273,
   "end": 55.424,
   "text": "Easy way to remember it: inherent risk, minus whatever the controls take away."
  },
  {
   "start": 55.774,
   "end": 69.818,
   "text": "So at Kestrel, only the plant-floor jump hosts can reach that control screen. You need multi-factor authentication on the virtual private network to get to those jump hosts. And any other connection to that port fires an alert."
  },
  {
   "start": 70.168,
   "end": 78.221,
   "text": "That's a lot smaller. But it's not gone. If an attacker takes over one of those jump hosts, they can still reach the service."
  },
  {
   "start": 78.571,
   "end": 83.075,
   "text": "Residual risk is never zero. The real question is: is it low enough?"
  },
  {
   "start": 83.775,
   "end": 92.749,
   "text": "And here's the key part. Low enough isn't your call as the analyst. Leadership sets it, and they set it in three bands."
  },
  {
   "start": 93.099,
   "end": 98.396,
   "text": "Risk appetite is how much risk the organization is willing to take on to hit its goals."
  },
  {
   "start": 98.746,
   "end": 104.633,
   "text": "Risk tolerance is risk above the appetite that they'll still accept, but only with conditions."
  },
  {
   "start": 104.983,
   "end": 110.946,
   "text": "And unacceptable risk is exactly what it sounds like. They won't take it on, for any reason."
  },
  {
   "start": 111.646,
   "end": 117.541,
   "text": "So your job is to take each residual risk, figure out which band it lands in, and act on it."
  },
  {
   "start": 117.891,
   "end": 122.183,
   "text": "If it's inside the appetite, it's accepted. You keep monitoring it."
  },
  {
   "start": 122.533,
   "end": 132.405,
   "text": "If it's in the tolerance band, it can still be accepted, but only with a signed, time-limited exception from the business owner and the chief information security officer."
  },
  {
   "start": 132.755,
   "end": 140.702,
   "text": "If it's unacceptable, you mitigate further or avoid it altogether, and if that can't happen in time, you escalate."
  },
  {
   "start": 141.052,
   "end": 148.13,
   "text": "And notice who signs. You measure the risk and you document it. The business owner is the one who accepts it."
  },
  {
   "start": 148.83,
   "end": 152.641,
   "text": "One more thing. Every organization sets its own appetite."
  },
  {
   "start": 152.991,
   "end": 158.669,
   "text": "A bank or a hospital is sitting on sensitive data under strict regulation, so their appetite is low."
  },
  {
   "start": 159.019,
   "end": 165.165,
   "text": "A young start-up chasing growth might set a high one. They'll live with more risk to move faster."
  },
  {
   "start": 165.515,
   "end": 173.904,
   "text": "Kestrel's somewhere in between: low for anything that could stop production or expose customer data, higher for internal technology projects."
  },
  {
   "start": 174.254,
   "end": 183.357,
   "text": "So the exact same residual risk can be fine at one company and unacceptable at another. Always check the stated appetite before you decide."
  },
  {
   "start": 184.057,
   "end": 186.724,
   "text": "Alright, three things to take into the exam."
  },
  {
   "start": 187.074,
   "end": 191.314,
   "text": "Inherent risk is before controls. Residual risk is after."
  },
  {
   "start": 191.664,
   "end": 196.224,
   "text": "Appetite, tolerance, and unacceptable risk are all set by leadership."
  },
  {
   "start": 196.574,
   "end": 201.869,
   "text": "And you, the analyst, place the risk and document it. The business owner accepts it."
  },
  {
   "start": 202.219,
   "end": 208,
   "text": "Now head over to the lab, and you'll gather the evidence for that control screen exception yourself."
  }
 ]
};
