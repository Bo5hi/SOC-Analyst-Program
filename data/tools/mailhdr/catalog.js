SOC_TOOLS.registerCatalog('mailhdr', [
  { id: 'tutorial-headers', title: 'Tutorial: reading headers bottom-up', week: 0, summary: 'A normal supplier email, a display-name impersonation that passes every check, and a Microsoft 365-format header.' },
  { id: 'w06-header-verdicts', title: 'Header verdicts for Emails 1-3', week: 6, summary: 'The three user-reported emails from Monday\'s lab: an executive spoof, a lookalike supplier, and a bank notice sent through a mail service.' },
  { id: 'w06-queue', title: 'Week 6 Monday queue: one header per ticket', week: 6, summary: 'Eleven reported and gateway-flagged messages from KST-6101 to KST-6111: bank notices, lookalike suppliers, an executive spoof, a QR code lure, a newsletter and a phishing simulation.' },
  { id: 'w06-invoice-overdue', title: 'The "Invoice overdue" campaign', week: 6, summary: 'Compare the campaign copy, a genuine message from the real supplier, and a quarantined second-wave copy.' },
  { id: 'w14-shift1-fedfreight', title: 'Week 14 Shift 1: "Freight delivery exception"', week: 14, summary: 'The campaign copy delivered to pgibson, the copy dlang reported, and an ordinary carrier email from the same morning. SPF and DKIM pass on the lure.' }
]);
