window.SOC_VIDEOS = window.SOC_VIDEOS || {};
window.SOC_VIDEOS["w06d1-spf-dkim-dmarc"] = {
 "id": "w06d1-spf-dkim-dmarc",
 "title": "SPF, DKIM and DMARC",
 "src": "media/video/w06d1-spf-dkim-dmarc.mp4",
 "poster": "media/video/w06d1-spf-dkim-dmarc.jpg",
 "seconds": 310,
 "cues": [
  {
   "start": 0.8,
   "end": 13.371,
   "text": "Almost every header question comes down to three checks: Sender Policy Framework, DomainKeys Identified Mail, and Domain-based Message Authentication, Reporting and Conformance."
  },
  {
   "start": 13.721,
   "end": 20.404,
   "text": "Each one asks a different question. Mix them up and you'll misread the header, so let's take them one at a time."
  },
  {
   "start": 21.104,
   "end": 24.93,
   "text": "First, a quick reminder. Every email has two senders."
  },
  {
   "start": 25.28,
   "end": 34.912,
   "text": "The envelope sender is the MAIL FROM in the conversation between mail servers. Servers use it, and it ends up in the Return-Path header."
  },
  {
   "start": 35.262,
   "end": 40.985,
   "text": "The header From is inside the message. That's the one the user actually sees in Outlook."
  },
  {
   "start": 41.335,
   "end": 48.144,
   "text": "Nothing in the mail protocol forces those two to match. These three checks exist to close that gap."
  },
  {
   "start": 48.844,
   "end": 61.267,
   "text": "The Sender Policy Framework asks: is this server allowed to send for this domain? The receiver takes the MAIL FROM domain and checks the connecting address against its published list."
  },
  {
   "start": 61.617,
   "end": 69.339,
   "text": "Kestrel's record lists exactly two addresses, then ends in dash all. Anything else is a hard fail."
  },
  {
   "start": 69.689,
   "end": 81.7,
   "text": "Tilde all is a softfail: accept it, but treat it as suspicious. Question mark all is neutral. And none means there's no record."
  },
  {
   "start": 82.05,
   "end": 91.346,
   "text": "So when a partsfinder server sends with a Kestrel address in MAIL FROM, it isn't on the list. The sender policy check fails."
  },
  {
   "start": 91.696,
   "end": 103.29,
   "text": "Two limits. The sender policy checks the envelope, not the From the user sees. And it breaks on plain forwarding, because the forwarder's address was never listed."
  },
  {
   "start": 103.99,
   "end": 111.803,
   "text": "DomainKeys Identified Mail asks something different: did this domain sign the message, and has it changed since?"
  },
  {
   "start": 112.153,
   "end": 118.174,
   "text": "The sender hashes the body, then signs that hash along with a list of headers, using its private key."
  },
  {
   "start": 118.524,
   "end": 129.4,
   "text": "Two tags matter most. d= is the signing domain. s= is the selector, which tells the receiver where to find the public key in the domain's records."
  },
  {
   "start": 129.75,
   "end": 136.383,
   "text": "Pass means it verified. Fail means something in the signed content changed. None means nobody signed it."
  },
  {
   "start": 136.733,
   "end": 147.198,
   "text": "Unlike the sender policy, this signature survives forwarding, because it travels inside the message. But a mailing list footer or a link rewrite breaks it."
  },
  {
   "start": 147.898,
   "end": 157.791,
   "text": "The third check, the domain's policy check, connects all this to what the user actually sees. It ties the other two checks to the domain in the From header."
  },
  {
   "start": 158.141,
   "end": 166.055,
   "text": "To pass, it needs one of two things. Either the sender policy passed, and the MAIL FROM domain lines up with the From domain."
  },
  {
   "start": 166.405,
   "end": 174.165,
   "text": "Or the signature passed, and the d= domain lines up with the From domain. That lining up is called alignment."
  },
  {
   "start": 174.515,
   "end": 182.979,
   "text": "Relaxed alignment is the default. It just needs the same organizational domain. Strict needs an exact match."
  },
  {
   "start": 183.679,
   "end": 189.783,
   "text": "Let's try it. The message is From statements@fprairiebank.example."
  },
  {
   "start": 190.133,
   "end": 203.218,
   "text": "The sender policy passed for the mailer's domain, which doesn't align. But the signature passed for fprairiebank itself. One aligned pass is enough, so the policy check passes."
  },
  {
   "start": 203.568,
   "end": 212.8,
   "text": "Here both pass, but only for the mailer's domains. Neither matches the From. The policy check fails, even with two passes."
  },
  {
   "start": 213.15,
   "end": 222.669,
   "text": "And here the sender policy passed for a bounce subdomain of fprairiebank. Under relaxed alignment, that counts. Pass."
  },
  {
   "start": 223.019,
   "end": 235.583,
   "text": "When the policy check fails, the receiver applies the domain's published policy. And attackers love domains stuck at p=none: reports, but no protection."
  },
  {
   "start": 236.283,
   "end": 248.556,
   "text": "You'll find all three results in one header: Authentication-Results. Only trust the one your own gateway stamped, here mx1.kestrelmfg.example."
  },
  {
   "start": 248.906,
   "end": 261.161,
   "text": "smtp.mailfrom is the domain the sender policy checked. header.d is the signing domain. And header.from is the domain the policy check protected."
  },
  {
   "start": 261.511,
   "end": 269.631,
   "text": "p= is the published policy. dis= is the disposition: what actually happened to this message."
  },
  {
   "start": 269.981,
   "end": 278.525,
   "text": "One warning. A pass only means the domain really sent it. A lookalike domain or a hijacked supplier mailbox can pass all three."
  },
  {
   "start": 279.225,
   "end": 281.368,
   "text": "Okay, three things for the exam."
  },
  {
   "start": 281.718,
   "end": 286.478,
   "text": "The Sender Policy Framework checks the envelope sender against the address that connected."
  },
  {
   "start": 286.828,
   "end": 292.317,
   "text": "DomainKeys Identified Mail checks a signature for the d= domain."
  },
  {
   "start": 292.667,
   "end": 302.31,
   "text": "Domain-based Message Authentication, Reporting and Conformance checks alignment with the From header. And p=none means monitor only."
  },
  {
   "start": 302.66,
   "end": 308.237,
   "text": "Now head to the lab and work the Monday queue: eleven reported emails and gateway alerts."
  }
 ]
};
