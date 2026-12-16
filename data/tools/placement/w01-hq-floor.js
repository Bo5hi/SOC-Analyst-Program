SOC_TOOLS.registerData('placement', 'w01-hq-floor', {
  title: 'Kestrel HQ ground floor: physical controls',
  kind: 'Floor plan',
  trayLabel: 'Controls',
  brief: '<p>Facilities is refitting the ground floor of Kestrel HQ in Kansas City after the audit. Priya Natarajan (CISO) signed off these requirements. Place each control where it meets a requirement. Two of the items in the tray are not physical controls and do not belong on a floor plan.</p>' +
    '<ol>' +
    '<li>Staff walking to their cars after the evening shift complained that the lot is dark. Light the parking lot only when someone is there.</li>' +
    '<li>Every visitor is recorded, with time in and out, and handed a temporary badge before going past reception.</li>' +
    '<li>Entering the server room takes two factors: something you have and something you know.</li>' +
    '<li>Only IT staff badges open the network closet.</li>' +
    '<li>Pickups and deliveries at the loading dock door are recorded on video.</li>' +
    '<li>No vehicle can be driven through the glass front doors.</li>' +
    '<li>Anyone walking up to the server room is warned that entry is restricted to authorized staff.</li>' +
    '</ol>',
  plan: {
    w: 1000, h: 680,
    areas: [
      { x: 40, y: 560, w: 300, h: 110, outside: true },
      { x: 360, y: 560, w: 600, h: 110, outside: true }
    ],
    rooms: [
      { label: 'Server room', x: 40, y: 20, w: 180, h: 240 },
      { label: 'Network closet', x: 220, y: 20, w: 160, h: 240 },
      { label: 'Conference room', x: 380, y: 20, w: 260, h: 240 },
      { label: 'Shipping and loading dock', x: 640, y: 20, w: 320, h: 240 },
      { label: 'Corridor', x: 40, y: 260, w: 920, h: 40, lx: 430, ly: 287 },
      { label: 'Lobby and reception', x: 40, y: 300, w: 260, h: 240 },
      { label: 'Open office', x: 300, y: 300, w: 460, h: 240 },
      { label: 'Break room', x: 760, y: 300, w: 200, h: 240 }
    ],
    doors: [
      { x: 100, y: 256, w: 60, h: 8 }, { x: 270, y: 256, w: 60, h: 8 }, { x: 480, y: 256, w: 60, h: 8 }, { x: 760, y: 256, w: 60, h: 8 },
      { x: 120, y: 296, w: 60, h: 8 }, { x: 500, y: 296, w: 60, h: 8 }, { x: 830, y: 296, w: 60, h: 8 },
      { x: 120, y: 536, w: 100, h: 8 }, { x: 956, y: 90, w: 8, h: 110 }
    ]
  },
  zones: [
    { id: 'walkway', label: 'Front walkway', x: 170, y: 585 },
    { id: 'reception', label: 'Reception desk', x: 170, y: 400 },
    { id: 'server-door', label: 'Server room door', x: 130, y: 190, cap: 2 },
    { id: 'closet-door', label: 'Network closet door', x: 300, y: 190 },
    { id: 'conference', label: 'Conference room', x: 510, y: 120 },
    { id: 'dock-door', label: 'Loading dock door', x: 895, y: 120 },
    { id: 'office', label: 'Open office', x: 530, y: 400 },
    { id: 'break', label: 'Break room', x: 860, y: 400 },
    { id: 'lot', label: 'Parking lot', x: 700, y: 585 }
  ],
  items: [
    { id: 'floodlight', label: 'Motion-activated floodlight', icon: 'light', zones: ['lot'], why: 'Requirement 1. Lighting that switches on when someone is there deters crime and lets cameras and people see. Physical and deterrent; many sources also call it preventive.' },
    { id: 'visitor-log', label: 'Visitor log and temporary badges', icon: 'log', zones: ['reception'], why: 'Requirement 2. Reception is the one place every visitor passes. The log is a record you can review later, so it is detective, and the staff who run it make it an operational control.' },
    { id: 'smartcard', label: 'Smart-card reader with PIN pad', icon: 'keypad', zones: ['server-door'], why: 'Requirement 3. A card (something you have) plus a PIN (something you know) is two factors. Physical and technical, and preventive.' },
    { id: 'badge', label: 'Badge reader', icon: 'reader', zones: ['closet-door'], why: 'Requirement 4. One factor is enough for the closet; the strong two-factor reader belongs on the higher-value server room. Physical and technical, preventive.' },
    { id: 'camera', label: 'IP camera', icon: 'camera', zones: ['dock-door'], why: 'Requirement 5. Recording does not stop anyone; it detects and provides evidence. Physical and detective. A visible camera also deters.' },
    { id: 'bollards', label: 'Steel bollards', icon: 'bollard', zones: ['walkway'], why: 'Requirement 6. Bollards outside the entrance stop a vehicle before it reaches the glass. Physical and preventive.' },
    { id: 'sign', label: 'Restricted area sign', icon: 'sign', zones: ['server-door'], why: 'Requirement 7. A sign warns but cannot stop anyone: a physical deterrent. It shares the server room door with the two-factor reader.' },
    { id: 'aup', label: 'Acceptable use policy', icon: 'policy', zones: [], why: 'An administrative (managerial) control. It applies to people everywhere, not to a spot on the floor plan, so it stays in the tray.' },
    { id: 'fw-rule', label: 'Firewall deny rule', icon: 'rule', zones: [], why: 'A technical control enforced in software on the firewall. It has no physical location on this plan, so it stays in the tray.' }
  ]
});
