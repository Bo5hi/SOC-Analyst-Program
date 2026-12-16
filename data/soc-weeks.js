window.SOC_WEEKS = [];

window.SOC_DOMAINS = [
  {
    "id": "d1",
    "n": 1,
    "name": "Security Operations",
    "weight": 34
  },
  {
    "id": "d2",
    "n": 2,
    "name": "Vulnerability Management",
    "weight": 26
  },
  {
    "id": "d3",
    "n": 3,
    "name": "Incident Response and Management",
    "weight": 24
  },
  {
    "id": "d4",
    "n": 4,
    "name": "Reporting and Communication",
    "weight": 16
  }
];

window.SOC_PACE = { readWpm: 120, writeWpm: 10, minPerQuestion: 1.5, dayTarget: 120, weekMin: 450, weekMax: 510 };

window.SOC_addTechniques = function (list) {
  list.forEach(function (t) {
    if (!window.SOC_TECHNIQUES.some(function (x) { return x.id === t.id; })) window.SOC_TECHNIQUES.push(t);
  });
};

window.SOC_addAlerts = function (sets, alerts) {
  (sets || []).forEach(function (s) {
    if (!window.SOC_ALERT_SETS.some(function (x) { return x.id === s.id; })) window.SOC_ALERT_SETS.push(s);
  });
  (alerts || []).forEach(function (a) { window.SOC_ALERTS.push(a); });
};
