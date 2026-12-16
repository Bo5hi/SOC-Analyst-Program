SOC_TOOLS.registerData('mailhdr', 'w14-shift1-fedfreight', {
  title: 'Week 14 Shift 1: "Freight delivery exception"',
  brief: '<p>Monday 2027-04-12, quarter close in Finance. The email gateway grouped 23 copies of "Freight delivery exception - BOL 44721" into one campaign (KST-14001). Below are the copy delivered to pgibson, the copy dlang reported with the Report Phishing button, and an ordinary carrier email that sholt received the same morning. All header times are UTC unless the header says otherwise.</p>' +
    '<ol><li>Read message A bottom-up. Which server handed the message to Kestrel\'s gateway, and from which IP address?</li>' +
    '<li>Compare From, Reply-To and Return-Path. Where would a reply go?</li>' +
    '<li>Read the authentication results. What do SPF and DKIM prove here, and what do they not prove?</li>' +
    '<li>Put A and B side by side. What tells you they are the same campaign?</li>' +
    '<li>Use message C as a baseline for real carrier mail.</li></ol>',
  orgDomains: ['kestrelmfg.example'],
  knownDomains: ['freightquote.example', 'carrierlink.example'],
  knownNames: ['Dana Whitfield', 'Priya Natarajan'],
  messages: [
    {
      label: 'A. Campaign copy delivered to pgibson',
      note: 'Pulled from the gateway quarantine copy after KST-14001 fired. Delivered 08:04 CDT.',
      raw: [
        'Return-Path: <bounce-44721@mail.fedfreight-notices.example>',
        'Received: from mx1.kestrelmfg.example (mx1.kestrelmfg.example [203.0.113.15])',
        '        by KST-EXCH-HYB-01.corp.kestrelmfg.example (10.20.2.40) with ESMTPS id 8F2C41A7D0',
        '        for <pgibson@kestrelmfg.example>; Mon, 12 Apr 2027 13:04:12 +0000',
        'Authentication-Results: mx1.kestrelmfg.example;',
        '        spf=pass (mx1.kestrelmfg.example: domain of bounce-44721@mail.fedfreight-notices.example designates 192.0.2.149 as permitted sender) smtp.mailfrom=bounce-44721@mail.fedfreight-notices.example;',
        '        dkim=pass header.d=fedfreight-notices.example header.s=fn2027 header.b=Hq72LwXe;',
        '        dmarc=none header.from=fedfreight-notices.example',
        'X-KST-Gateway-Action: deliver; url-rewrite=1',
        'X-KST-Campaign: CMP-0412-0007 (23 recipients)',
        'Received: from mail.fedfreight-notices.example (mail.fedfreight-notices.example [192.0.2.149])',
        '        by mx1.kestrelmfg.example (KestrelGW) with ESMTPS id 7Qm3ZrK2pV',
        '        for <pgibson@kestrelmfg.example>; Mon, 12 Apr 2027 13:04:10 +0000',
        'DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=fedfreight-notices.example; s=fn2027;',
        '        h=from:reply-to:to:subject:date:message-id; bh=0b7Hn2c9wE1sPqLmZ3vX8yR4tU6aK5dF0gJ2hN7cB1o=; b=Hq72LwXe',
        'From: "FedFreight Notices" <notices@fedfreight-notices.example>',
        'Reply-To: "FedFreight Billing Desk" <billing@fedfreight-claims.test>',
        'To: pgibson@kestrelmfg.example',
        'Subject: Freight delivery exception - BOL 44721 - action required',
        'Date: Mon, 12 Apr 2027 08:04:05 -0500',
        'Message-ID: <20270412130405.44721.a91f@mail.fedfreight-notices.example>',
        'MIME-Version: 1.0',
        'Content-Type: text/html; charset="UTF-8"',
        '',
        'Your shipment BOL 44721 could not be delivered. View the exception notice and confirm the delivery address within 24 hours to avoid storage fees.'
      ].join('\n')
    },
    {
      label: 'B. Copy reported by dlang (Report Phishing button)',
      note: 'The same campaign, delivered to dlang at 08:06 CDT and reported at 08:49 CDT. He did not click.',
      raw: [
        'Return-Path: <bounce-44721@mail.fedfreight-notices.example>',
        'Received: from mx1.kestrelmfg.example (mx1.kestrelmfg.example [203.0.113.15])',
        '        by KST-EXCH-HYB-01.corp.kestrelmfg.example (10.20.2.40) with ESMTPS id 8F2C41B190',
        '        for <dlang@kestrelmfg.example>; Mon, 12 Apr 2027 13:06:31 +0000',
        'Authentication-Results: mx1.kestrelmfg.example;',
        '        spf=pass (mx1.kestrelmfg.example: domain of bounce-44721@mail.fedfreight-notices.example designates 192.0.2.149 as permitted sender) smtp.mailfrom=bounce-44721@mail.fedfreight-notices.example;',
        '        dkim=pass header.d=fedfreight-notices.example header.s=fn2027 header.b=Pz81QmYc;',
        '        dmarc=none header.from=fedfreight-notices.example',
        'X-KST-Gateway-Action: deliver; url-rewrite=1',
        'X-KST-Campaign: CMP-0412-0007 (23 recipients)',
        'Received: from mail.fedfreight-notices.example (mail.fedfreight-notices.example [192.0.2.149])',
        '        by mx1.kestrelmfg.example (KestrelGW) with ESMTPS id 7Qm3ZsA81c',
        '        for <dlang@kestrelmfg.example>; Mon, 12 Apr 2027 13:06:29 +0000',
        'DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=fedfreight-notices.example; s=fn2027;',
        '        h=from:reply-to:to:subject:date:message-id; bh=Q2m8Xv1cT7rLpZ0wK4nJ6sY9uE3aH5gB8dF1oN2iR7c=; b=Pz81QmYc',
        'From: "FedFreight Notices" <notices@fedfreight-notices.example>',
        'Reply-To: "FedFreight Billing Desk" <billing@fedfreight-claims.test>',
        'To: dlang@kestrelmfg.example',
        'Subject: Freight delivery exception - BOL 44721 - action required',
        'Date: Mon, 12 Apr 2027 08:06:24 -0500',
        'Message-ID: <20270412130624.44721.c03e@mail.fedfreight-notices.example>',
        'MIME-Version: 1.0',
        'Content-Type: text/html; charset="UTF-8"'
      ].join('\n')
    },
    {
      label: 'C. Ordinary carrier email to sholt',
      note: 'A tracking update from a carrier portal Finance uses every week. Delivered 07:41 CDT.',
      raw: [
        'Return-Path: <notify@mail.freightquote.example>',
        'Received: from mx1.kestrelmfg.example (mx1.kestrelmfg.example [203.0.113.15])',
        '        by KST-EXCH-HYB-01.corp.kestrelmfg.example (10.20.2.40) with ESMTPS id 8F2C3E0127',
        '        for <sholt@kestrelmfg.example>; Mon, 12 Apr 2027 12:41:19 +0000',
        'Authentication-Results: mx1.kestrelmfg.example;',
        '        spf=pass (mx1.kestrelmfg.example: domain of notify@mail.freightquote.example designates 198.51.100.214 as permitted sender) smtp.mailfrom=notify@mail.freightquote.example;',
        '        dkim=pass header.d=freightquote.example header.s=s2026 header.b=Kd09WqTr;',
        '        dmarc=pass (p=reject dis=none) header.from=freightquote.example',
        'X-KST-Gateway-Action: deliver',
        'Received: from out2.mail.freightquote.example (out2.mail.freightquote.example [198.51.100.214])',
        '        by mx1.kestrelmfg.example (KestrelGW) with ESMTPS id 7Qm3Y0d5Hs',
        '        for <sholt@kestrelmfg.example>; Mon, 12 Apr 2027 12:41:17 +0000',
        'From: "FreightQuote Tracking" <notify@freightquote.example>',
        'To: sholt@kestrelmfg.example',
        'Subject: PRO 88120 delivered - Kestrel Manufacturing, Sedalia MO',
        'Date: Mon, 12 Apr 2027 12:41:14 +0000',
        'Message-ID: <trk.88120.20270412124114@freightquote.example>',
        'MIME-Version: 1.0',
        'Content-Type: text/html; charset="UTF-8"'
      ].join('\n')
    }
  ]
});
