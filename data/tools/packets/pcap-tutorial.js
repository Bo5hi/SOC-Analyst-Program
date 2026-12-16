SOC_TOOLS.registerData('packets', 'pcap-tutorial', {
  title: 'Tutorial: one workstation, four protocols',
  file: 'kst-nsm01-tutorial-2027-02-08.pcapng',
  week: 5,
  start: '2027-02-08T15:10:00Z',
  description: 'A short capture from the edge sensor KST-NSM-01 while engineering desktop KST-ENG-WS-002 (10.10.30.12) pings its domain controller, looks up two web sites, downloads two pages over plain HTTP and opens an HTTPS session. Every packet is here (no sampling). All times are UTC.',
  guide: [
    'Read the packet list top to bottom. Which packets are ICMP, which are DNS, which are TCP? Look at the row colors.',
    'Click packet 1 and expand Internet Protocol Version 4 in the details pane. Click Source Address and watch which 4 bytes light up in the bytes pane.',
    'Type dns in the filter bar and press Enter. Which query got "No such name"? Which name was an alias (CNAME)?',
    'Filter tcp.flags.syn == 1 && tcp.flags.ack == 0 to see every new TCP connection. How many are there?',
    'Find the three-way handshake to 198.51.100.44 port 80. Right-click a packet in it and choose Follow, HTTP Stream.',
    'Open File, Export Objects, HTTP. What files came back and what are their SHA-256 hashes?',
    'Filter tls.handshake.type == 1 and read the Server Name (SNI) in the Client Hello. Why can you see the name but not the page?',
    'Change View, Time Display Format to UTC Date and Time of Day. What time did the HTTPS session start?'
  ],
  hosts: {
    '10.10.30.12': { name: 'KST-ENG-WS-002' },
    '10.20.1.10': { name: 'KST-DC-01' }
  },
  packets: [
    { t: 0.000, s: '10.10.30.12', d: '10.20.1.10', icmp: { type: 8, id: 1, seq: 41 } },
    { t: 0.0006, s: '10.20.1.10', d: '10.10.30.12', icmp: { type: 0, id: 1, seq: 41 } },
    { t: 1.0012, s: '10.10.30.12', d: '10.20.1.10', icmp: { type: 8, id: 1, seq: 42 } },
    { t: 1.0019, s: '10.20.1.10', d: '10.10.30.12', icmp: { type: 0, id: 1, seq: 42 } },
    { t: 3.2104, c: '10.10.30.12:61002', sv: '10.20.1.10:53', dns: { id: 0x5a11, q: 'wpad.corp.kestrelmfg.example', qt: 'A', rc: 3 } },
    { t: 4.0150, c: '10.10.30.12:61007', sv: '10.20.1.10:53', rtt: 0.0213, dns: { id: 0x1cb7, q: 'www.pumpparts-catalog.example', qt: 'A', an: [{ t: 'CNAME', d: 'cdn.pumpparts-catalog.example' }, '198.51.100.44'], ttl: 300 } },
    { t: 4.0410, c: '10.10.30.12:52114', sv: '198.51.100.44:80', rtt: 0.031, x: [
      { d: 'c', http: { m: 'GET', u: '/catalog/index.html', h: 'www.pumpparts-catalog.example', ua: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0', hd: [['Accept', 'text/html,application/xhtml+xml'], ['Accept-Encoding', 'identity'], ['Accept-Language', 'en-US,en;q=0.9'], ['Connection', 'keep-alive']] } },
      { d: 's', http: { c: 200, ct: 'text/html', srv: 'nginx', body: '<!doctype html>\n<html><head><title>Pump Parts Catalog</title></head>\n<body>\n<h1>Industrial pump parts</h1>\n<p>Impellers, seals, bearings and housings for centrifugal pumps.</p>\n<ul>\n<li><a href="/catalog/impellers.html">Impellers</a></li>\n<li><a href="/catalog/seals.html">Mechanical seals</a></li>\n<li><a href="/catalog/pricing.txt">2027 price list (text)</a></li>\n</ul>\n</body></html>\n' } },
      { d: 'c', dt: 1.84, http: { m: 'GET', u: '/catalog/pricing.txt', h: 'www.pumpparts-catalog.example', ua: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0', hd: [['Accept', 'text/plain,*/*'], ['Referer', 'http://www.pumpparts-catalog.example/catalog/index.html'], ['Connection', 'keep-alive']] } },
      { d: 's', http: { c: 200, ct: 'text/plain', srv: 'nginx', body: 'PART      DESCRIPTION                         UNIT PRICE (USD)\nIMP-2210  Impeller, 10 in, cast iron           412.00\nIMP-2214  Impeller, 14 in, stainless steel     986.50\nSEAL-310  Mechanical seal kit, 1.75 in         138.25\nBRG-6308  Ball bearing 6308-2RS                 41.90\nHSG-0900  Volute housing, 9 in                1,240.00\n' } }
    ], dur: 6.2 },
    { t: 12.5302, c: '10.10.30.12:61022', sv: '10.20.1.10:53', dns: { id: 0x7e02, q: 'login.idp-service.example', qt: 'A', an: ['198.51.100.35'], ttl: 60 } },
    { t: 12.5531, c: '10.10.30.12:52131', sv: '198.51.100.35:443', rtt: 0.024, tls: { v: '1.3', sni: 'login.idp-service.example', alpn: ['h2', 'http/1.1'], enc: 2950, req: 612, resp: 3880 }, dur: 2.4 }
  ]
});
