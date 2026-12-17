window.SOC_VIDEOS = window.SOC_VIDEOS || {};
window.SOC_VIDEOS["w08d2-cloud-identity"] = {
 "id": "w08d2-cloud-identity",
 "title": "Getting past MFA: token theft, consent phishing and MFA fatigue",
 "src": "media/video/w08d2-cloud-identity.mp4",
 "poster": "media/video/w08d2-cloud-identity.jpg",
 "seconds": 295,
 "cues": [
  {
   "start": 0.8,
   "end": 10.504,
   "text": "Multi-factor authentication is great. But attackers have three good ways around it in Microsoft 365, and each one leaves tracks in the logs."
  },
  {
   "start": 10.854,
   "end": 18.278,
   "text": "Stolen session cookies, malicious app consent, and multi-factor authentication fatigue. Let's take them one at a time."
  },
  {
   "start": 18.978,
   "end": 22.309,
   "text": "First up, adversary-in-the-middle phishing."
  },
  {
   "start": 22.659,
   "end": 31.835,
   "text": "The link in the email opens a reverse proxy, built with a kit like Evilginx. It sits between the victim and the real Microsoft sign-in page."
  },
  {
   "start": 32.185,
   "end": 40.346,
   "text": "The proxy fetches the real page live, so the victim types their password, approves the push, and lands in their real mailbox."
  },
  {
   "start": 40.696,
   "end": 50.253,
   "text": "Meanwhile, the proxy kept two things: the password and, more importantly, the session cookie Microsoft issued after multi-factor authentication."
  },
  {
   "start": 50.603,
   "end": 57.544,
   "text": "The attacker imports that cookie into their own browser, and they're in. No password, no multi-factor prompt."
  },
  {
   "start": 58.244,
   "end": 65.56,
   "text": "So why didn't multi-factor authentication help? Because the victim really did complete it. They just did it for the attacker."
  },
  {
   "start": 65.91,
   "end": 73.733,
   "text": "Push, text message and one-time codes all lose here. The user completes them in real time, right through the proxy."
  },
  {
   "start": 74.083,
   "end": 87.976,
   "text": "Phishing-resistant methods win: hardware security keys, passkeys, Windows Hello for Business, certificates. They're bound to the real site, so a proxy on another domain can't finish the sign-in."
  },
  {
   "start": 88.326,
   "end": 95.202,
   "text": "Conditional Access that requires a compliant device helps too, because the replayed cookie comes from the attacker's machine."
  },
  {
   "start": 95.552,
   "end": 102.588,
   "text": "If a cookie's already stolen, revoke the user's sessions. A password reset alone doesn't end an existing session."
  },
  {
   "start": 103.288,
   "end": 111.378,
   "text": "So what does that look like in SigninLogs? First, a sign-in from an address the user never uses, often a hosting provider."
  },
  {
   "start": 111.728,
   "end": 124.301,
   "text": "You'll see 50074, then 0. The detail says multi-factor authentication successfully completed, because the real user really approved it. But there's no device identifier."
  },
  {
   "start": 124.651,
   "end": 136.665,
   "text": "Minutes later, a second address signs in, and the detail says the multi-factor requirement was satisfied by a claim in the token. No password, no prompt. That's the cookie being replayed."
  },
  {
   "start": 137.015,
   "end": 145.965,
   "text": "Then, usually within the hour, the attacker gets to work: inbox rules, reading mail, maybe registering their own multi-factor method."
  },
  {
   "start": 146.665,
   "end": 155.432,
   "text": "Next, consent phishing. This time the attacker doesn't need the password. They get the user to click Accept on an app's permission prompt."
  },
  {
   "start": 155.782,
   "end": 162.269,
   "text": "That one click makes Entra ID create a service principal for the app, plus a delegated permission grant."
  },
  {
   "start": 162.619,
   "end": 172.167,
   "text": "If the app asked for Mail.ReadWrite, Mail.Send and offline_access, it can read and send that user's mail with a refresh token."
  },
  {
   "start": 172.517,
   "end": 179.733,
   "text": "And here's the nasty part. That access lasts as long as the grant exists, even after the password is reset."
  },
  {
   "start": 180.083,
   "end": 190.283,
   "text": "In AuditLogs, look for \"Consent to application\" with IsAdminConsent false, an unverified publisher, and mail scopes."
  },
  {
   "start": 190.633,
   "end": 199.841,
   "text": "To prevent it, allow user consent only for verified publishers and low-risk permissions. Everything else goes through an admin consent workflow."
  },
  {
   "start": 200.541,
   "end": 210.468,
   "text": "Last one: multi-factor authentication fatigue. It's cruder. The attacker already has the password, and just keeps sending push requests, often late at night."
  },
  {
   "start": 210.818,
   "end": 214.369,
   "text": "They're hoping the user taps Approve just to make it stop."
  },
  {
   "start": 214.719,
   "end": 227.343,
   "text": "In the log, you get one 50074 for the correct password, then a run of 500121, user declined, all from one unfamiliar address."
  },
  {
   "start": 227.693,
   "end": 234.441,
   "text": "The detection is simple: five or more declined multi-factor requests for one user in an hour."
  },
  {
   "start": 234.791,
   "end": 243.059,
   "text": "Even if every push was denied, the attacker knows the password. Reset it, talk to the user, and check that address against other accounts."
  },
  {
   "start": 243.409,
   "end": 249.373,
   "text": "Number matching makes this much harder, because the user has to type the number shown on the sign-in screen."
  },
  {
   "start": 250.073,
   "end": 252.927,
   "text": "Alright, three things to take into the exam."
  },
  {
   "start": 253.277,
   "end": 265.353,
   "text": "If the user approved the multi-factor prompt and the attacker still got in from another address, that's token theft. The fix is phishing-resistant methods and revoking sessions, not \"turn on multi-factor.\""
  },
  {
   "start": 265.703,
   "end": 274.018,
   "text": "If the user got a pile of push prompts they didn't expect, that's multi-factor authentication fatigue, and the password's already compromised."
  },
  {
   "start": 274.368,
   "end": 282.174,
   "text": "And a malicious app consent survives a password reset. You have to find it in AuditLogs and remove it."
  },
  {
   "start": 282.524,
   "end": 293.325,
   "text": "Now head to the lab. Maria Reyes signed in to what looked like Microsoft 365. Your job: investigate and contain the takeover."
  }
 ]
};
