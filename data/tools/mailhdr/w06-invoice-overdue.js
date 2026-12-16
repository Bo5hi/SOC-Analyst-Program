SOC_TOOLS.registerData('mailhdr', 'w06-invoice-overdue', {
  title: 'Week 6: the "Invoice overdue" campaign',
  brief: '<p>Thursday 2027-02-18. Maria Reyes reported "Invoice overdue: INV-20417 final notice" from Brightline Steel. Kestrel\'s real supplier domain is <code>brightlinesteel.example</code> (registered 2011). Compare three copies of mail from "Brightline Steel" that reached the gateway that day. All times are UTC.</p>' +
    '<ol><li>Message A is the copy delivered to dlang (the raw header in the lab). Record the sending IP, the authentication results and the sender domain.</li>' +
    '<li>Message B is an ordinary statement from the real supplier the same morning. Put A and B side by side: what is the same, and what differs?</li>' +
    '<li>Message C is a copy from the second wave, which the gateway quarantined. Which hop data changed between the waves? Use it with the mail trace in Kestrel Search to scope both waves.</li>' +
    '<li>Why did all three pass DMARC, and what does that tell you about relying on authentication results?</li></ol>',
  orgDomains: ['kestrelmfg.example'],
  knownDomains: ['brightlinesteel.example'],
  messages: [
    {
      label: 'A. Campaign copy delivered to dlang',
      note: 'The raw header from the lab.',
      raw: [
        'Return-Path: <billing@brightline-steel.example>',
        'Received: from mx1.kestrelmfg.example (mx1.kestrelmfg.example [203.0.113.15])',
        '        by KST-EXCH-HYB-01.corp.kestrelmfg.example (10.20.2.40) with ESMTPS id 5B91F0A3D2',
        '        for <dlang@kestrelmfg.example>; Thu, 18 Feb 2027 14:02:02 +0000',
        'Authentication-Results: mx1.kestrelmfg.example;',
        '        spf=pass (mx1.kestrelmfg.example: domain of billing@brightline-steel.example designates 203.0.113.42 as permitted sender) smtp.mailfrom=billing@brightline-steel.example;',
        '        dkim=pass header.d=brightline-steel.example header.s=k1 header.b=Vw3n7QaP;',
        '        dmarc=pass (p=none dis=none) header.from=brightline-steel.example',
        'X-KST-Gateway-Action: deliver',
        'Received: from mta2.brightline-steel.example (mta2.brightline-steel.example [203.0.113.42])',
        '        by mx1.kestrelmfg.example (KestrelGW) with ESMTPS id 4Wr1Bn5Tq7z',
        '        for <dlang@kestrelmfg.example>; Thu, 18 Feb 2027 14:02:00 +0000',
        'From: "Brightline Steel Accounts Receivable" <billing@brightline-steel.example>',
        'To: dlang@kestrelmfg.example',
        'Subject: Invoice overdue: INV-20417 final notice',
        'Date: Thu, 18 Feb 2027 08:01:57 -0600',
        'Message-ID: <INV20417.bc53@brightline-steel.example>',
        'MIME-Version: 1.0',
        'Content-Type: text/html; charset="UTF-8"'
      ].join('\n')
    },
    {
      label: 'B. Real supplier statement to mprice',
      note: 'A normal message from Brightline Steel\'s real domain, delivered at 13:02 UTC (row 1 of the mail trace).',
      raw: [
        'Return-Path: <ar@brightlinesteel.example>',
        'Received: from mx1.kestrelmfg.example (mx1.kestrelmfg.example [203.0.113.15])',
        '        by KST-EXCH-HYB-01.corp.kestrelmfg.example (10.20.2.40) with ESMTPS id 3A7D21C0E8',
        '        for <mprice@kestrelmfg.example>; Thu, 18 Feb 2027 13:02:10 +0000',
        'Authentication-Results: mx1.kestrelmfg.example;',
        '        spf=pass (mx1.kestrelmfg.example: domain of ar@brightlinesteel.example designates 192.0.2.21 as permitted sender) smtp.mailfrom=ar@brightlinesteel.example;',
        '        dkim=pass header.d=brightlinesteel.example header.s=bls2026 header.b=Rk4tW8cN;',
        '        dmarc=pass (p=reject dis=none) header.from=brightlinesteel.example',
        'X-KST-Gateway-Action: deliver',
        'Received: from mail.brightlinesteel.example (mail.brightlinesteel.example [192.0.2.21])',
        '        by mx1.kestrelmfg.example (KestrelGW) with ESMTPS id 4Wr0Kx2Pc4z',
        '        for <mprice@kestrelmfg.example>; Thu, 18 Feb 2027 13:02:08 +0000',
        'Received: from ar-billing01.corp.brightlinesteel.example (ar-billing01.corp.brightlinesteel.example [10.4.12.30])',
        '        by mail.brightlinesteel.example (Postfix) with ESMTPS id 8C2F0E1D97',
        '        for <mprice@kestrelmfg.example>; Thu, 18 Feb 2027 07:02:06 -0600 (CST)',
        'DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=brightlinesteel.example; s=bls2026;',
        '        t=1802955726; h=from:to:subject:date:message-id;',
        '        bh=Px8vN2qL5tR0wY3bC6eF9hJ1kM4nQ7sU0vX3zA6cD9g=; b=Rk4tW8cN...',
        'From: "Brightline Steel AR" <ar@brightlinesteel.example>',
        'To: mprice@kestrelmfg.example',
        'Subject: Statement for January 2027',
        'Date: Thu, 18 Feb 2027 07:02:05 -0600',
        'Message-ID: <jesh.43@brightlinesteel.example>',
        'MIME-Version: 1.0',
        'Content-Type: multipart/mixed; boundary="=_bls_7731"'
      ].join('\n')
    },
    {
      label: 'C. Second-wave copy to tlopez (quarantined)',
      note: 'Held at the gateway, so only the gateway\'s own headers exist. It never reached Exchange.',
      raw: [
        'Return-Path: <billing@brightline-steel.example>',
        'X-KST-Gateway-Action: quarantine (sender reputation: campaign match)',
        'Authentication-Results: mx1.kestrelmfg.example;',
        '        spf=pass (mx1.kestrelmfg.example: domain of billing@brightline-steel.example designates 203.0.113.43 as permitted sender) smtp.mailfrom=billing@brightline-steel.example;',
        '        dkim=pass header.d=brightline-steel.example header.s=k1 header.b=Tn6c0LeR;',
        '        dmarc=pass (p=none dis=none) header.from=brightline-steel.example',
        'Received: from mta3.brightline-steel.example (mta3.brightline-steel.example [203.0.113.43])',
        '        by mx1.kestrelmfg.example (KestrelGW) with ESMTPS id 4Wr3Fq9Vd2z',
        '        for <tlopez@kestrelmfg.example>; Thu, 18 Feb 2027 15:11:10 +0000',
        'From: "Brightline Steel Accounts Receivable" <billing@brightline-steel.example>',
        'To: tlopez@kestrelmfg.example',
        'Subject: Invoice overdue: INV-20417 final notice',
        'Date: Thu, 18 Feb 2027 09:11:07 -0600',
        'Message-ID: <INV20417.cb21@brightline-steel.example>',
        'MIME-Version: 1.0',
        'Content-Type: text/html; charset="UTF-8"'
      ].join('\n')
    }
  ]
});
