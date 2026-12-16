SOC_TOOLS.registerData('placement', 'tutorial', {
  title: 'Tutorial: how placement questions work',
  kind: 'Practice',
  trayLabel: 'Items',
  brief: '<p>A placement question gives you requirements and a plan. Each item goes to the spot that meets a requirement, and some items belong nowhere, so you leave them in the tray. Try this small one:</p>' +
    '<ol>' +
    '<li>The storage room door locks with a key.</li>' +
    '<li>The front door is recorded on video.</li>' +
    '</ol>' +
    '<p>Drag each item to a spot (or click the item, then the spot), then press Score. A tick means the item is right; a cross means it is in the wrong place or should have stayed in the tray.</p>',
  plan: {
    w: 800, h: 420,
    areas: [{ label: 'Outside', x: 20, y: 330, w: 760, h: 80, outside: true, lx: 32, ly: 395 }],
    rooms: [
      { label: 'Storage room', x: 20, y: 20, w: 300, h: 300 },
      { label: 'Office', x: 320, y: 20, w: 460, h: 300 }
    ],
    doors: [{ x: 316, y: 220, w: 8, h: 70 }, { x: 500, y: 316, w: 90, h: 8 }]
  },
  zones: [
    { id: 'storage-door', label: 'Storage room door', x: 260, y: 255 },
    { id: 'front-door', label: 'Front door', x: 545, y: 360 },
    { id: 'desk', label: 'Office desk', x: 600, y: 140 }
  ],
  items: [
    { id: 'lock', label: 'Keyed door lock', icon: 'lock', zones: ['storage-door'], why: 'Requirement 1. A lock is a physical, preventive control.' },
    { id: 'camera', label: 'IP camera', icon: 'camera', zones: ['front-door'], why: 'Requirement 2. A camera is a physical, detective control.' },
    { id: 'training', label: 'Security awareness training', icon: 'policy', zones: [], why: 'Training is administrative. It has no place on a floor plan, so it stays in the tray.' }
  ]
});
