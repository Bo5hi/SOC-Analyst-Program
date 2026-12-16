window.SOC_VIDEOS = window.SOC_VIDEOS || {};
window.SOC_VIDEOS["w08d2-cloud-identity"] = {
 "id": "w08d2-cloud-identity",
 "title": "Getting past MFA: token theft, consent phishing and MFA fatigue",
 "src": "media/video/w08d2-cloud-identity.mp4",
 "poster": "media/video/w08d2-cloud-identity.jpg",
 "seconds": 276,
 "cues": [
  {
   "start": 0.8,
   "end": 9.155,
   "text": "MFA is great. But attackers have three good ways around it in Microsoft 365, and each one leaves tracks in the logs."
  },
  {
   "start": 9.505,
   "end": 16.495,
   "text": "Stolen session cookies, malicious app consent, and MFA fatigue. Let's take them one at a time."
  },
  {
   "start": 17.195,
   "end": 21.47,
   "text": "First up, adversary-in-the-middle phishing, or AiTM."
  },
  {
   "start": 21.82,
   "end": 30.62,
   "text": "The link in the email opens a reverse proxy, built with a kit like Evilginx. It sits between the victim and the real Microsoft sign-in page."
  },
  {
   "start": 30.97,
   "end": 38.915,
   "text": "The proxy fetches the real page live, so the victim types their password, approves the push, and lands in their real mailbox."
  },
  {
   "start": 39.265,
   "end": 47.895,
   "text": "Meanwhile, the proxy kept two things: the password and, more importantly, the session cookie Microsoft issued after MFA."
  },
  {
   "start": 48.245,
   "end": 55.11,
   "text": "The attacker imports that cookie into their own browser, and they're in. No password, no MFA prompt."
  },
  {
   "start": 55.81,
   "end": 63.01,
   "text": "So why didn't MFA help? Because the victim really did complete MFA. They just did it for the attacker."
  },
  {
   "start": 63.36,
   "end": 70.79,
   "text": "Push, SMS and one-time codes all lose here. The user completes them in real time, right through the proxy."
  },
  {
   "start": 71.14,
   "end": 83.3,
   "text": "Phishing-resistant methods win: FIDO2 keys, passkeys, Windows Hello for Business, certificates. They're bound to the real site, so a proxy on another domain can't finish the sign-in."
  },
  {
   "start": 83.65,
   "end": 90.715,
   "text": "Conditional Access that requires a compliant device helps too, because the replayed cookie comes from the attacker's machine."
  },
  {
   "start": 91.065,
   "end": 98.395,
   "text": "If a cookie's already stolen, revoke the user's sessions. A password reset alone doesn't end an existing session."
  },
  {
   "start": 99.095,
   "end": 107.25,
   "text": "So what does that look like in SigninLogs? First, a sign-in from an IP the user never uses, often a hosting provider."
  },
  {
   "start": 107.6,
   "end": 117.905,
   "text": "You'll see 50074, then 0. MFA says successfully completed, because the real user really approved it. But there's no device ID."
  },
  {
   "start": 118.255,
   "end": 129.265,
   "text": "Minutes later, a second IP signs in with \"MFA requirement satisfied by claim in the token.\" No password, no prompt. That's the cookie being replayed."
  },
  {
   "start": 129.615,
   "end": 138.155,
   "text": "Then, usually within the hour, the attacker gets to work: inbox rules, reading mail, maybe registering their own MFA method."
  },
  {
   "start": 138.855,
   "end": 147.715,
   "text": "Next, consent phishing. This time the attacker doesn't need the password. They get the user to click Accept on an app's permission prompt."
  },
  {
   "start": 148.065,
   "end": 154.56,
   "text": "That one click makes Entra ID create a service principal for the app, plus a delegated permission grant."
  },
  {
   "start": 154.91,
   "end": 162.73,
   "text": "If the app asked for Mail.ReadWrite, Mail.Send and offline_access, it can read and send that user's mail with a refresh token."
  },
  {
   "start": 163.08,
   "end": 170.39,
   "text": "And here's the nasty part. That access lasts as long as the grant exists, even after the password is reset."
  },
  {
   "start": 170.74,
   "end": 179.5,
   "text": "In AuditLogs, look for \"Consent to application\" with IsAdminConsent false, an unverified publisher, and mail scopes."
  },
  {
   "start": 179.85,
   "end": 188.75,
   "text": "To prevent it, allow user consent only for verified publishers and low-risk permissions. Everything else goes through an admin consent workflow."
  },
  {
   "start": 189.45,
   "end": 199.155,
   "text": "Last one: MFA fatigue. It's cruder. The attacker already has the password, and just keeps sending push requests, often late at night."
  },
  {
   "start": 199.505,
   "end": 203.11,
   "text": "They're hoping the user taps Approve just to make it stop."
  },
  {
   "start": 203.46,
   "end": 213.96,
   "text": "In the log, you get one 50074 for the correct password, then a run of 500121, user declined, all from one unfamiliar IP."
  },
  {
   "start": 214.31,
   "end": 219.87,
   "text": "The detection is simple: five or more declined MFA requests for one user in an hour."
  },
  {
   "start": 220.22,
   "end": 228.98,
   "text": "Even if every push was denied, the attacker knows the password. Reset it, talk to the user, and check that IP against other accounts."
  },
  {
   "start": 229.33,
   "end": 235.33,
   "text": "Number matching makes this much harder, because the user has to type the number shown on the sign-in screen."
  },
  {
   "start": 236.03,
   "end": 239.33,
   "text": "Alright, three things to take into the exam."
  },
  {
   "start": 239.68,
   "end": 251,
   "text": "If the user approved MFA and the attacker still got in from another IP, that's token theft. The fix is phishing-resistant MFA and revoking sessions, not \"enable MFA.\""
  },
  {
   "start": 251.35,
   "end": 258.845,
   "text": "If the user got a pile of push prompts they didn't expect, that's MFA fatigue, and the password's already compromised."
  },
  {
   "start": 259.195,
   "end": 265.8,
   "text": "And a malicious app consent survives a password reset. You have to find it in AuditLogs and remove it."
  },
  {
   "start": 266.15,
   "end": 274.68,
   "text": "Now head to the lab. Maria Reyes signed in to what looked like Microsoft 365. Your job: investigate and contain the takeover."
  }
 ]
};
