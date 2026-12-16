window.SOC_VIDEOS = window.SOC_VIDEOS || {};
window.SOC_VIDEOS["w06d1-spf-dkim-dmarc"] = {
 "id": "w06d1-spf-dkim-dmarc",
 "title": "SPF, DKIM and DMARC",
 "src": "media/video/w06d1-spf-dkim-dmarc.mp4",
 "poster": "media/video/w06d1-spf-dkim-dmarc.jpg",
 "seconds": 269,
 "cues": [
  {
   "start": 0.8,
   "end": 7.44,
   "text": "Almost every header question comes down to three checks: SPF, DKIM and DMARC."
  },
  {
   "start": 7.79,
   "end": 14.45,
   "text": "Each one asks a different question. Mix them up and you'll misread the header, so let's take them one at a time."
  },
  {
   "start": 15.15,
   "end": 19.96,
   "text": "First, a quick reminder. Every email has two senders."
  },
  {
   "start": 20.31,
   "end": 28.405,
   "text": "The envelope sender is the MAIL FROM in the SMTP conversation. Servers use it, and it ends up in the Return-Path header."
  },
  {
   "start": 28.755,
   "end": 34.315,
   "text": "The header From is inside the message. That's the one the user actually sees in Outlook."
  },
  {
   "start": 34.665,
   "end": 42.685,
   "text": "Nothing in SMTP forces those two to match. SPF, DKIM and DMARC exist to close that gap."
  },
  {
   "start": 43.385,
   "end": 52.97,
   "text": "SPF asks: is this server allowed to send for this domain? The receiver takes the MAIL FROM domain and checks the connecting IP against its SPF record."
  },
  {
   "start": 53.32,
   "end": 60.095,
   "text": "Kestrel's record lists exactly two addresses, then ends in dash all. Anything else is a hard fail."
  },
  {
   "start": 60.445,
   "end": 69.275,
   "text": "Tilde all is a softfail: accept it, but treat it as suspicious. Question mark all is neutral. And none means there's no record."
  },
  {
   "start": 69.625,
   "end": 77.075,
   "text": "So when a partsfinder server sends with a Kestrel address in MAIL FROM, it isn't on the list. SPF fails."
  },
  {
   "start": 77.425,
   "end": 87.47,
   "text": "Two limits. SPF checks the envelope, not the From the user sees. And it breaks on plain forwarding, because the forwarder's IP was never listed."
  },
  {
   "start": 88.17,
   "end": 94.47,
   "text": "DKIM asks something different: did this domain sign the message, and has it changed since?"
  },
  {
   "start": 94.82,
   "end": 101,
   "text": "The sender hashes the body, then signs that hash along with a list of headers, using its private key."
  },
  {
   "start": 101.35,
   "end": 111.2,
   "text": "Two tags matter most. d= is the signing domain. s= is the selector, which tells the receiver where to find the public key in DNS."
  },
  {
   "start": 111.55,
   "end": 118.735,
   "text": "Pass means it verified. Fail means something in the signed content changed. None means nobody signed it."
  },
  {
   "start": 119.085,
   "end": 128.68,
   "text": "Unlike SPF, DKIM survives forwarding, because the signature travels inside the message. But a mailing list footer or a link rewrite breaks it."
  },
  {
   "start": 129.38,
   "end": 137.37,
   "text": "DMARC is the one that connects all this to what the user actually sees. It ties SPF and DKIM to the domain in the From header."
  },
  {
   "start": 137.72,
   "end": 145.42,
   "text": "To pass, it needs one of two things. Either SPF passed, and the MAIL FROM domain lines up with the From domain."
  },
  {
   "start": 145.77,
   "end": 153.25,
   "text": "Or DKIM passed, and the d= domain lines up with the From domain. That lining up is called alignment."
  },
  {
   "start": 153.6,
   "end": 161.17,
   "text": "Relaxed alignment is the default. It just needs the same organizational domain. Strict needs an exact match."
  },
  {
   "start": 161.87,
   "end": 167.45,
   "text": "Let's try it. The message is From statements@fprairiebank.example."
  },
  {
   "start": 167.8,
   "end": 178.67,
   "text": "SPF passed for the mailer's domain, which doesn't align. But DKIM passed for fprairiebank itself. One aligned pass is enough, so DMARC passes."
  },
  {
   "start": 179.02,
   "end": 187.58,
   "text": "Here both pass, but only for the mailer's domains. Neither matches the From. DMARC fails, even with two passes."
  },
  {
   "start": 187.93,
   "end": 196.33,
   "text": "And here SPF passed for a bounce subdomain of fprairiebank. Under relaxed alignment, that counts. Pass."
  },
  {
   "start": 196.68,
   "end": 206.315,
   "text": "When DMARC fails, the receiver applies the domain's policy. And attackers love domains stuck at p=none: reports, but no protection."
  },
  {
   "start": 207.015,
   "end": 217.445,
   "text": "You'll find all three results in one header: Authentication-Results. Only trust the one your own gateway stamped, here mx1.kestrelmfg.example."
  },
  {
   "start": 217.795,
   "end": 227.47,
   "text": "smtp.mailfrom is the domain SPF checked. header.d is the DKIM signer. And header.from is the domain DMARC protected."
  },
  {
   "start": 227.82,
   "end": 235.19,
   "text": "p= is the published policy. dis= is the disposition: what actually happened to this message."
  },
  {
   "start": 235.54,
   "end": 244.19,
   "text": "One warning. A pass only means the domain really sent it. A lookalike domain or a hijacked supplier mailbox can pass all three."
  },
  {
   "start": 244.89,
   "end": 247.73,
   "text": "Okay, three things for the exam."
  },
  {
   "start": 248.08,
   "end": 252.195,
   "text": "SPF checks the envelope sender against the IP that connected."
  },
  {
   "start": 252.545,
   "end": 256.29,
   "text": "DKIM checks a signature for the d= domain."
  },
  {
   "start": 256.64,
   "end": 262.2,
   "text": "DMARC checks alignment with the From header. And p=none means monitor only."
  },
  {
   "start": 262.55,
   "end": 268.175,
   "text": "Now head to the lab and work the Monday queue: eleven reported emails and gateway alerts."
  }
 ]
};
