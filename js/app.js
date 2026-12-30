const Z = [
  ["Internet", "Untrusted"],
  ["Corporate", "Level 4–5"],
  ["DMZ", "Level 3.5"],
  ["Operations", "Level 3"],
  ["Supervisory", "Level 2"],
  ["Control", "Level 1"],
  ["Process", "Level 0"],
];
let dev = [
  ["Attacker host", 0],
  ["User laptop", 1],
  ["AD and mail server", 1],
  ["Jump server", 2],
  ["Historian mirror", 2],
  ["Historian", 3],
  ["SIEM and IDS sensor", 3],
  ["SCADA server", 4],
  ["HMI", 4],
  ["Engineering workstation", 4],
  ["PLC", 5],
  ["SunSpec inverter gateway", 5],
  ["Pump, tank and PV array", 6],
].map((a) => ({ n: a[0], z: a[1] }));
const DR = () =>
  [
    [0, 1, "443", "allow", 1],
    [1, 2, "443", "allow", 1],
    [2, 3, "1433", "allow", 1],
    [3, 4, "4840", "allow", 1],
    [4, 5, "502", "allow", 1],
    [1, 4, "3389", "allow", 1],
    [0, 5, "any", "allow", 0],
  ].map((r) => ({ a: r[0], b: r[1], port: r[2], act: r[3], on: !!r[4] }));
let R = DR(),
  note = "";
const NET = [
  "203.0.113.0/24",
  "10.10.10.0/24",
  "10.20.20.0/24",
  "10.30.30.0/24",
  "10.40.40.0/24",
  "10.50.50.0/24",
  "10.60.60.0/24",
].map((c, i) => ({ c, v: i ? i * 10 : 0 }));
const num = (c) => {
  const m = /^(\d+)\.(\d+)\.(\d+)\.(\d+)(?:\/(\d+))?$/.exec(c);
  if (!m || m.slice(1, 5).some((x) => x > 255) || m[5] > 32) return null;
  const n = m.slice(1, 5).reduce((a, x) => a * 256 + +x, 0),
    size = 2 ** (32 - (m[5] ?? 32)),
    lo = n - (n % size);
  return { n, lo, hi: lo + size - 1 };
};
const inNet = (ip, c) => {
  const a = num(ip),
    b = num(c);
  return !!a && !!b && a.n > b.lo && a.n < b.hi;
};
function freeIp(z) {
  const b = num(NET[z].c);
  if (!b) return "";
  for (let n = b.lo + 10; n < b.hi; n++) {
    const ip = [24, 16, 8, 0].map((k) => Math.floor(n / 2 ** k) % 256).join(".");
    if (!dev.some((d) => d.ip == ip)) return ip;
  }
  return "";
}
dev.forEach((d) => (d.ip = freeIp(d.z)));
const match = (a, b, port) =>
  R.findIndex((r) => r.on && r.a == a && r.b == b && (r.port == "any" || r.port == port));
const allowed = (a, b, port) => {
  const i = match(a, b, port);
  return i >= 0 && R[i].act == "allow";
};
const open = (a, b) =>
  R.some((r) => r.a == a && r.b == b && r.on && r.act == "allow" && allowed(a, b, r.port));
const PORT = { mail: "443", rdp: "3389", write: "502", remote: "443", db: "1433", opc: "4840" };
const ipOf = (z) => dev.find((d) => d.z == z)?.ip || NET[z].c;
const zsel = (attr, v) =>
  `<select ${attr}>${Z.map((z, i) => `<option value="${i}" ${i == v ? "selected" : ""}>${z[0]}</option>`).join("")}</select>`;
const inp = (attr, v, w) => `<input ${attr} value="${esc(String(v))}" size="${w}">`;
const GUIDE = [
  [
    "1. Learn the layers",
    "Open Design. Zones follow the Purdue model: Level 0 is the physical process, Level 4–5 is the business network. The DMZ stops business and control networks talking directly.",
  ],
  [
    "2. Plan addressing",
    "Open Network. Give each zone its own subnet and VLAN. Every device address must sit inside its zone’s subnet and be unique.",
  ],
  [
    "3. Write the policy",
    "Open Policy. Rules are read top to bottom, the first match wins, and unmatched traffic is denied. Allow only the source, destination and port a task needs. Use Test traffic to confirm.",
  ],
  [
    "4. Validate",
    "Open Validate and fix every failed check. Change one thing at a time so you know what fixed it.",
  ],
  [
    "5. Attack and defend",
    "Open Attack. Run each scenario, then break the chain with a rule or control. Try to stop it at the earliest step.",
  ],
  [
    "6. Investigate",
    "Open Logs. Compare source and destination addresses, and see how single events become a correlated alert. Turn IDS off and compare.",
  ],
  [
    "7. Watch the process",
    "Open Process. A cyber action matters because of its physical effect. Compare a network block with an independent safety trip.",
  ],
];
const C = {
  mfa: ["MFA on remote access", 0],
  patch: ["Patching and hardening", 0],
  allow: ["Modbus write allow-listing", 0],
  ids: ["IDS and SIEM monitoring", 1],
};
const V = {
  "User laptop": [["Outdated browser", "High", "Patch"]],
  "AD and mail server": [["Weak password policy", "High", "Enforce MFA"]],
  "Jump server": [["RDP without MFA", "Critical", "Enable MFA"]],
  Historian: [["Default database account", "High", "Change credentials"]],
  "SCADA server": [["Unsupported OS", "Critical", "Upgrade or isolate"]],
  HMI: [["Shared operator login", "Medium", "Named accounts"]],
  "Engineering workstation": [["Unrestricted USB", "High", "Device control"]],
  PLC: [["Unauthenticated Modbus writes", "Critical", "Allow-list writes"]],
  "SunSpec inverter gateway": [["Cleartext Modbus TCP", "High", "Isolate and filter"]],
};
const AT = {
  phish: [
    "Phishing to PLC manipulation",
    [
      [0, 1, "Phishing mail opened on laptop", "mail"],
      [1, 4, "RDP to engineering workstation", "rdp"],
      [4, 5, "Unauthorised Modbus write to PLC", "write"],
    ],
  ],
  pivot: [
    "Pivot through the DMZ",
    [
      [0, 1, "Credentials stolen", "mail"],
      [1, 2, "Login to jump server", "remote"],
      [2, 3, "Historian queried", "db"],
      [3, 4, "OPC UA session to SCADA", "opc"],
      [4, 5, "Unauthorised Modbus write to PLC", "write"],
    ],
  ],
  modem: ["Vendor modem to inverter", [[0, 5, "SunSpec power limit set to 0%", "write"]]],
};
const TQ = {
  "Phishing mail opened on laptop": "T0865 Spearphishing attachment",
  "RDP to engineering workstation": "T0886 Remote services",
  "Unauthorised Modbus write to PLC": "T0855 Unauthorized command message",
  "Credentials stolen": "T0859 Valid accounts",
  "Login to jump server": "T0822 External remote services",
  "Historian queried": "T0811 Data from information repositories",
  "OPC UA session to SCADA": "T0886 Remote services",
  "SunSpec power limit set to 0%": "T0836 Modify parameter",
};
AT.custom = ["Custom scenario (build your own)", []];
let tab = "Learn",
  logs = [],
  alerts = [],
  hit = new Set(),
  result = "",
  scan = false,
  bad = false,
  t = 0,
  atk = "phish",
  timer;
// parameters: key, label, unit, min, max, step, value
const PD = [
  ["vol", "Tank volume", "m³", 5, 100, 5, 20],
  ["qp", "Pump flow", "m³/h", 5, 60, 1, 30],
  ["qd", "Water demand", "m³/h", 0, 50, 1, 15],
  ["lo", "PLC pump start level", "%", 10, 60, 1, 40],
  ["hi", "PLC pump stop level", "%", 61, 90, 1, 75],
  ["al", "HMI high alarm", "%", 70, 95, 1, 85],
  ["kwp", "PV array", "kWp", 100, 350, 10, 300],
  ["inv", "Inverter rating", "kW", 100, 300, 10, 250],
  ["g", "Irradiance", "W/m²", 0, 1100, 50, 800],
  ["ta", "Ambient temperature", "°C", 10, 45, 1, 32],
  ["spd", "Simulated minutes per second", "min", 1, 10, 1, 2],
  ["lim", "Attacker's WMaxLimPct value", "%", 0, 100, 5, 0],
  ["pr", "PV performance ratio", "", 0.6, 1, 0.01, 0.9],
  ["low", "HMI low alarm", "%", 5, 40, 1, 20],
  ["tl", "Safety trip level", "%", 80, 99, 1, 95],
  ["noise", "Demand variation", "%", 0, 50, 5, 0],
  ["dly", "Attack step delay", "s", 0.5, 5, 0.5, 1.5],
];
const P = Object.fromEntries(PD.map((p) => [p[0], p[6]]));
let lv = 60,
  pump = false,
  trip = false,
  sis = 0,
  eff = "",
  clock = 0,
  done = {};
const O = {
  impact: "auto",
  mode: "auto",
  token: false,
  zeroday: false,
  from: 1,
  target: -1,
  type: "passive",
  sev: "0",
  ndev: "PLC",
  nsev: "High",
  sfrom: 0,
  sto: 1,
  stype: "mail",
};
const sel = (k, list) =>
  `<select data-o="${k}" aria-label="${k}">${list.map(([v, l]) => `<option value="${esc(String(v))}" ${String(v) == String(O[k]) ? "selected" : ""}>${esc(String(l))}</option>`).join("")}</select>`;
const STEP = {
  mail: ["Phishing delivery", "T0865 Spearphishing attachment"],
  rdp: ["Remote desktop session", "T0886 Remote services"],
  remote: ["Remote access login", "T0822 External remote services"],
  db: ["Historian database query", "T0811 Data from information repositories"],
  opc: ["OPC UA session", "T0886 Remote services"],
  write: ["Unauthorised Modbus write", "T0855 Unauthorized command message"],
};
const zl = () => Z.map((z, i) => [i, z[0]]),
  SEV = { Low: 1, Medium: 2, High: 3, Critical: 4 };
const sliders = (keys) =>
  `<div class="par">${PD.filter((p) => keys.includes(p[0]))
    .map(
      (p) =>
        `<label>${p[1]}: <b id="o_${p[0]}">${P[p[0]]}</b> ${p[2]}<input type="range" data-p="${p[0]}" min="${p[3]}" max="${p[4]}" step="${p[5]}" value="${P[p[0]]}"></label>`,
    )
    .join("")}</div>`;
function pv() {
  const tc = P.ta + ((45 - 20) / 800) * P.g,
    dc = ((P.kwp * P.g) / 1000) * (1 - 0.004 * (tc - 25)) * P.pr,
    lim = bad && eff == "pv" ? P.lim : 100,
    cap = (P.inv * lim) / 100;
  return { tc, lim, w: Math.max(0, Math.min(dc, cap)), th: dc > cap && lim < 100 };
}
function step() {
  for (let i = 0; i < P.spd; i++) {
    const forced = bad && ["pump", "pumpoff", "spoof"].includes(eff);
    if (forced) pump = eff != "pumpoff";
    else if (O.mode != "auto") pump = O.mode == "on";
    else if (lv <= P.lo) pump = true;
    else if (lv >= P.hi) pump = false;
    if (sis && lv >= P.tl) trip = true;
    if (lv <= P.hi) trip = false;
    lv = Math.max(
      0,
      Math.min(
        100,
        lv +
          (((pump && !trip ? P.qp : 0) - P.qd * (1 + (P.noise / 100) * Math.sin(clock / 9))) /
            60 /
            P.vol) *
            100,
      ),
    );
    clock++;
    if (forced && lv >= 100) done.over = 1;
    if (forced && trip) done.sis = 1;
  }
}
function live() {
  const x = pv(),
    st = P.g == 0 ? "2 (sleeping)" : x.th ? "5 (throttled)" : "4 (MPPT)",
    on = pump && !trip;
  return `<p>Simulated time: ${Math.floor(clock / 60)} h ${clock % 60} min</p>${tbl(["Tag", "Value", "State"], [["Tank level", (bad && eff == "spoof" ? "60.0" : lv.toFixed(1)) + " %", bad && eff == "spoof" ? '<span class="ok">Normal</span>' : lv >= 100 ? '<b class="bad">Overflow</b>' : lv <= P.low ? '<b class="wn">Low alarm</b>' : lv >= P.al ? '<b class="bad">High alarm</b>' : '<span class="ok">Normal</span>'], ...(bad && eff == "spoof" ? [["Field gauge (independent)", lv.toFixed(1) + " %", '<b class="bad">HMI disagrees</b>']] : []), ["Pump", on ? "Running" : "Stopped", trip ? '<b class="wn">Safety trip</b>' : bad && ["pump", "pumpoff", "spoof"].includes(eff) ? '<b class="bad">Forced by attacker</b>' : '<span class="ok">Auto</span>'], ["Cell temperature", x.tc.toFixed(1) + " °C", ""], ["PV AC output", x.w.toFixed(1) + " kW", x.lim < 100 ? '<b class="bad">Limit written</b>' : '<span class="ok">Normal</span>']])}<h2>SunSpec points (simulated, engineering values)</h2>${tbl(
    ["Model", "Point", "Value"],
    [
      ["1 Common", "Mn", "DemoSolar"],
      ["103 Inverter", "W", Math.round(x.w * 1000) + " W"],
      ["103 Inverter", "St", st],
      ["123 Immediate controls", "WMaxLimPct", x.lim + " %"],
      ["123 Immediate controls", "WMaxLim_Ena", x.lim < 100 ? "1 (enabled)" : "0 (disabled)"],
    ],
  )}`;
}
const LS = [
  [
    "succ",
    "Run an attack with default settings and watch it succeed.",
    "Attack tab. Then read the Logs tab.",
  ],
  [
    "blocked",
    "Stop an attack with one rule or control.",
    "Policy or Design tab. Note which step it stops at.",
  ],
  ["valid", "Pass every validation check.", "Validate tab."],
  [
    "over",
    "Overflow the tank with the safety trip off.",
    "Run the phishing attack, then watch Process. Raise pump flow to speed it up.",
  ],
  [
    "sis",
    "Let the safety trip save the tank during an attack.",
    "Enable the trip on the Process tab and repeat.",
  ],
];
const $ = (s) => document.querySelector(s),
  esc = (s) => s.replace(/[&<>"]/g, (c) => "&#" + c.charCodeAt(0) + ";");
const tbl = (h, r) =>
  `<div class="wrap"><table><tr>${h.map((x) => `<th>${x}</th>`).join("")}</tr>${r.map((x) => `<tr>${x.map((y) => `<td>${y}</td>`).join("")}</tr>`).join("")}</table></div>`;
const chk = (on, attr, label) =>
  `<label><input type="checkbox" ${attr} ${on ? "checked" : ""}> ${label}</label>`;
const zones = () =>
  Z.map(
    (z, i) =>
      `<div class="zone ${hit.has(i) ? "hit" : ""}"><div><b>${z[0]}</b><small>${z[1]}</small></div><div class="row">${dev.map((d, j) => (d.z == i ? `<button class="dev ${hit.has(i) ? "hit" : ""}" data-del="${j}" title="Remove">${esc(d.n)} ×</button>` : "")).join("")}</div></div>`,
  ).join("");
function views() {
  const S = {};
  S.Design = () =>
    `<h2>Network zones</h2>${zones()}<div class="row"><input id="dn" placeholder="Device name" aria-label="Device name"><select id="dz" aria-label="Zone">${Z.map((z, i) => `<option value="${i}">${z[0]}</option>`).join("")}</select><button data-add>Add device</button></div><h2>Security controls</h2><div class="row">${Object.entries(
      C,
    )
      .map(([k, c]) => chk(c[1], `data-ctl="${k}"`, c[0]))
      .join("")}</div>`;
  S.Network = () =>
    `<h2>Zone addressing</h2>${tbl(
      ["Zone", "VLAN", "Subnet (CIDR)"],
      NET.map((x, i) => [
        Z[i][0],
        i
          ? inp(`data-vlan="${i}" type="number" min="1" max="4094" aria-label="VLAN"`, x.v, 5)
          : "n/a",
        inp(`data-net="${i}" aria-label="Subnet"`, x.c, 18),
      ]),
    )}<h2>Device addresses</h2>${tbl(
      ["Device", "Zone", "IP address"],
      dev.map((d, i) => [
        esc(d.n),
        Z[d.z][0],
        inp(`data-ip="${i}" aria-label="IP address"`, d.ip, 15) +
          (inNet(d.ip, NET[d.z].c) ? "" : ' <span class="bad">Outside subnet</span>'),
      ]),
    )}`;
  S.DMZ = () =>
    `<h2>DMZ hosts</h2><p>${
      dev
        .filter((d) => d.z == 2)
        .map((d) => esc(d.n) + " (" + esc(d.ip) + ")")
        .join(", ") || "None. Add one on the Design tab."
    }</p>${fwBlock("North NGFW", "n")}${fwBlock("South OT firewall", "s")}<p class="row">Listed source IPs ${inp('data-srcs aria-label="Listed source IPs"', srcs, 36)}</p>${fwBlock("Bypass path (skips DMZ)", "")}<h2>Guideline</h2><p>1. No rule should skip the DMZ: firewall inspection cannot see bypass traffic. 2. On the NGFW, permit only named services into the DMZ. 3. On the South firewall, prefer OT-initiated outbound replication and deny writes from above. 4. Name exact ports, then rerun each attack.</p>`;
  S.Policy = () =>
    `<h2>Firewall policy</h2><p>First matching rule wins. Anything unmatched is denied.</p>${ruleTbl(
      R.map((r, i) => i),
      true,
    )}<p class="row"><button data-newrule>Add rule</button><button data-default>Restore default policy</button></p><h2>Test traffic</h2><div class="row">${zsel('id="ts" aria-label="Source"', 1)}${zsel('id="td" aria-label="Destination"', 5)}<input id="tp" value="502" size="6" aria-label="Port"><button data-test>Test</button></div><p>${note}</p>`;
  S.Validate = () => {
    const ips = dev.map((d) => d.ip),
      nets = NET.map((x) => num(x.c));
    const q = [
      [
        "No direct Corporate to OT path",
        ![3, 4, 5, 6].some((z) => open(1, z)),
        "Deny or delete Corporate to OT rules",
      ],
      [
        "No direct Internet path past Corporate",
        ![2, 3, 4, 5, 6].some((z) => open(0, z)),
        "Remove Internet or modem rules into inner zones",
      ],
      [
        "No any-port allow rules",
        !R.some((r) => r.on && r.act == "allow" && r.port == "any"),
        "Name the exact port",
      ],
      [
        "Zone subnets are valid and separate",
        nets.every((a, i) => a && nets.every((b, j) => i == j || !b || a.hi < b.lo || b.hi < a.lo)),
        "Correct overlapping or invalid CIDRs",
      ],
      [
        "Device addresses are unique and in zone",
        dev.every((d) => inNet(d.ip, NET[d.z].c)) && new Set(ips).size == ips.length,
        "Correct addresses on the Network tab",
      ],
      [
        "DMZ exists and holds a server",
        dev.some((d) => d.z == 2),
        "Add a broker or jump server to the DMZ",
      ],
      ["MFA on remote access", C.mfa[1], "Enable MFA"],
      ["PLC writes restricted", C.allow[1], "Enable Modbus allow-listing"],
      ["Systems patched and hardened", C.patch[1], "Enable patching"],
      ["Monitoring active", C.ids[1], "Enable IDS and SIEM"],
    ];
    return `<h2>${q.filter((x) => x[1]).length} of ${q.length} checks pass</h2><p>Simplified checks inspired by IEC 62443 zones and conduits, not a compliance audit.</p>${tbl(
      ["Check", "Result", "Fix"],
      q.map((x) => [
        x[0],
        x[1] ? '<b class="ok">Pass</b>' : '<b class="bad">Fail</b>',
        x[1] ? "" : x[2],
      ]),
    )}`;
  };
  S.Scan = () =>
    `<h2>Vulnerability scan</h2><p class="row">Scanner in ${sel("from", zl())} Target ${sel("target", [[-1, "All zones"], ...zl()])} ${sel(
      "type",
      [
        ["passive", "Passive monitoring"],
        ["active", "Active probe"],
        ["cred", "Credentialed"],
      ],
    )} Minimum ${sel("sev", [
      ["0", "All severities"],
      ["2", "Medium+"],
      ["3", "High+"],
      ["4", "Critical"],
    ])}</p><button data-scan>Run scan</button>${scan ? scanOut() : ""}<h2>Add your own finding</h2><div class="row">${sel(
      "ndev",
      dev.map((d) => [d.n, d.n]),
    )} ${sel(
      "nsev",
      Object.keys(SEV).map((k) => [k, k]),
    )}<input id="fn" placeholder="Finding" aria-label="Finding"><button data-addf>Add</button></div>`;
  S.Attack = () =>
    `<h2>Attack simulation</h2><div class="row"><select id="atk" aria-label="Scenario">${Object.entries(
      AT,
    )
      .map(([k, a]) => `<option value="${k}" ${k == atk ? "selected" : ""}>${a[0]}</option>`)
      .join(
        "",
      )}</select><button data-run>Run attack</button><button data-reset>Reset</button></div><p class="row">Impact ${sel(
      "impact",
      [
        ["auto", "Scenario default"],
        ["pump", "Force pump on"],
        ["pumpoff", "Force pump off"],
        ["spoof", "Overfill and spoof HMI"],
        ["pv", "Curtail PV inverter"],
      ],
    )} ${chk(O.token, 'data-o="token"', "Attacker holds stolen MFA token")} ${chk(O.zeroday, 'data-o="zeroday"', "Zero-day (patching fails)")}</p>${sliders(["dly", "lim"])}${
      atk == "custom"
        ? `<h2>Build steps</h2><div class="row">From ${sel("sfrom", zl())} to ${sel("sto", zl())} ${sel(
            "stype",
            Object.entries(STEP).map(([k, v]) => [k, v[0] + " (" + PORT[k] + ")"]),
          )}<button data-addstep>Add step</button><button data-popstep>Remove last</button></div><p>Include a Modbus write step to affect the process.</p>`
        : ""
    }<p>${result}</p>${tbl(
      ["Step", "ATT&CK for ICS", "Firewall conduit", "What stops it"],
      AT[atk][1].map((s) => [
        s[2],
        TQ[s[2]] || STEP[s[3]][1],
        `${Z[s[0]][0]} to ${Z[s[1]][0]}, port ${PORT[s[3]]}`,
        "Policy deny" +
          ({
            mail: ", patching and hardening",
            rdp: ", MFA",
            remote: ", MFA",
            write: ", write allow-list",
          }[s[3]] || ""),
      ]),
    )}<h2>Attack path</h2>${zones()}`;
  S.Logs = () =>
    `<h2>Attack demonstration</h2><p>${result || "Run an attack to fill this log."}</p>${logs.length ? tbl(["#", "Step and path", "Result", "Why", "Guideline"], logs) : ""}<h2>Correlated alerts</h2>${alerts.length ? tbl(["Severity", "Alert"], alerts) : "<p>No alerts.</p>"}<h2>How to investigate</h2><p>Find the first blocked step, or the last successful one. Fix the earliest successful step first, change one control, rerun and compare.</p>`;
  S.Process = () =>
    `<h2>Process and HMI</h2><div id="live">${live()}</div><h2>Parameters</h2>${chk(sis, "data-sis", "Independent high-level safety trip")}<p class="row">Pump mode ${sel(
      "mode",
      [
        ["auto", "Auto (PLC)"],
        ["on", "Manual on"],
        ["off", "Manual off"],
      ],
    )}</p>${sliders(["vol", "qp", "qd", "noise", "lo", "hi", "al", "low", "tl", "pr", "kwp", "inv", "g", "ta", "spd"])}<p>PV model: array kWp × irradiance / 1000 × performance ratio, minus 0.4% per °C of cell temperature above 25 °C (NOCT 45 °C), capped by the inverter limit.</p>`;
  S.Learn = () =>
    `<h2>Learning guide</h2>${GUIDE.map((g) => `<details><summary><b>${g[0]}</b></summary><p>${g[1]}</p></details>`).join("")}<h2>${LS.filter((l) => done[l[0]]).length} of ${LS.length} exercises done</h2>${tbl(
      ["Exercise", "Hint", "Status"],
      LS.map((l) => [l[1], l[2], done[l[0]] ? '<b class="ok">Done</b>' : "To do"]),
    )}`;
  return S;
}
const FW = {
  sand: ["n", "NGFW: mail and URL sandbox", 0],
  geo: ["n", "NGFW: block untrusted Internet sources", 0],
  app: ["n", "NGFW: application control on remote access", 0],
  dpi: ["s", "South: Modbus inspection, read-only", 0],
  rdp: ["s", "South: block RDP", 0],
  src: ["s", "South: permit only listed source IPs", 0],
};
let srcs = "10.30.30.10, 10.40.40.10";
const fwName = (a, b) =>
  a == b
    ? "Same zone (no firewall)"
    : Math.max(a, b) <= 2
      ? "North NGFW"
      : Math.min(a, b) >= 2
        ? "South OT firewall"
        : "Bypass path (skips DMZ)";
const GL = {
  mail: "Filter and sandbox mail, patch endpoints, train users.",
  rdp: "Remove direct RDP from IT to OT. Use a DMZ jump server with MFA.",
  remote: "Require MFA, named accounts and time-limited access.",
  db: "Replicate one way to a DMZ mirror and restrict database accounts.",
  opc: "Allow only known client IPs and use OPC UA certificates.",
  write: "Allow-list writers and function codes, inspect Modbus, keep an independent safety trip.",
};
function inspect(a, b, t, ip) {
  const n = fwName(a, b),
    on = (k) => FW[k][2];
  if (n == "North NGFW") {
    if (on("sand") && t == "mail" && !O.zeroday) return FW.sand[1];
    if (on("geo") && a == 0) return FW.geo[1];
    if (on("app") && (t == "remote" || t == "rdp") && !O.token) return FW.app[1];
  }
  if (n == "South OT firewall") {
    if (
      on("src") &&
      !srcs
        .split(",")
        .map((x) => x.trim())
        .includes(ip)
    )
      return FW.src[1] + " (" + ip + " is not listed)";
    if (on("dpi") && t == "write") return FW.dpi[1];
    if (on("rdp") && t == "rdp") return FW.rdp[1];
  }
  return "";
}
const ruleTbl = (ids, move) =>
  ids.length
    ? tbl(
        ["On", "Source", "Destination", "Port", "Action", ""],
        ids.map((i) => {
          const r = R[i];
          return [
            chk(r.on, `data-r="${i}" data-k="on" aria-label="Enabled"`, ""),
            zsel(`data-r="${i}" data-k="a" aria-label="Source"`, r.a),
            zsel(`data-r="${i}" data-k="b" aria-label="Destination"`, r.b),
            inp(`data-r="${i}" data-k="port" aria-label="Port"`, r.port, 6),
            `<select data-r="${i}" data-k="act" aria-label="Action">${["allow", "deny"].map((a) => `<option ${a == r.act ? "selected" : ""}>${a}</option>`).join("")}</select>`,
            (move ? `<button data-up="${i}">Move up</button> ` : "") +
              `<button data-rm="${i}">Delete</button>`,
          ];
        }),
      )
    : "<p>No rules. Default deny applies.</p>";
const fwBlock = (name, k) =>
  `<h2>${name}</h2>${
    k
      ? `<p class="row">${Object.entries(FW)
          .filter(([, v]) => v[0] == k)
          .map(([id, v]) => chk(v[2], `data-fw="${id}"`, v[1]))
          .join("")}</p>`
      : ""
  }${ruleTbl(
    R.map((r, i) => i).filter((i) => fwName(R[i].a, R[i].b) == name),
    false,
  )}${k ? `<button data-addfw="${k}">Add ${k == "n" ? "NGFW" : "South"} rule</button>` : ""}`;
function scanOut() {
  const inScope = dev.filter((d) => O.target < 0 || d.z == O.target),
    from = +O.from,
    reach = (d) => O.type == "passive" || d.z == from || open(from, d.z),
    seen = inScope.filter(reach);
  const rows = seen.flatMap((d) =>
    (V[d.n] || [])
      .filter(
        (v) =>
          SEV[v[1]] >= +O.sev && (O.type != "passive" || !/password|database|login/.test(v[0])),
      )
      .map((v) => {
        const fixed =
          (C.patch[1] && /OS|browser|database|USB/.test(v[0])) ||
          (C.mfa[1] && /MFA|password/.test(v[0])) ||
          (C.allow[1] && /writes/.test(v[0]));
        return [
          esc(d.n),
          esc(d.ip),
          v[0],
          fixed
            ? '<span class="ok">Mitigated</span>'
            : `<span class="${v[1] == "Critical" ? "bad" : "wn"}">${v[1]}</span>`,
          v[2],
        ];
      }),
  );
  const warn =
    O.type == "active" && seen.some((d) => d.z >= 5)
      ? '<p class="bad">Caution: active probes can stall real PLCs. Use passive monitoring or a maintenance window.</p>'
      : "";
  return `<p>${seen.length} of ${inScope.length} devices reachable; ${rows.length} findings.</p>${warn}${tbl(["Device", "IP", "Finding", "Severity", "Remediation"], rows)}`;
}
function draw() {
  const S = views();
  const m = /<h2>(\d+) of (\d+) checks/.exec(S.Validate());
  if (m && m[1] == m[2]) done.valid = 1;
  $("#nav").innerHTML = Object.keys(S)
    .map((k) => `<button role="tab" aria-selected="${k == tab}" data-tab="${k}">${k}</button>`)
    .join("");
  $("#view").innerHTML = S[tab]();
}
const log = (s, e) => logs.unshift([new Date().toLocaleTimeString(), s, e]);
function reset() {
  clearTimeout(timer);
  logs = [];
  alerts = [];
  hit = new Set();
  result = "";
  bad = false;
}
function run() {
  reset();
  const steps = AT[atk][1];
  if (!steps.length) {
    result = "Add at least one step first.";
    draw();
    return;
  }
  let i = 0;
  hit.add(steps[0][0]);
  const row = (k, s, res, why) =>
    logs.push([
      k + 1,
      `<b>${s[2]}</b><br>${new Date().toLocaleTimeString()}<br>${esc(ipOf(s[0]))} to ${esc(ipOf(s[1]))}:${PORT[s[3]]}<br>${fwName(s[0], s[1])}`,
      res,
      why,
      GL[s[3]],
    ]);
  const next = () => {
    const [a, b, text, type] = steps[i],
      s = steps[i],
      port = PORT[type],
      ri = match(a, b, port),
      fw = fwName(a, b);
    let why =
      a != b && !allowed(a, b, port)
        ? ri < 0
          ? `${fw}: no rule matches, default deny`
          : `${fw}: rule ${ri + 1} denies it`
        : inspect(a, b, type, ipOf(a));
    if (!why)
      why =
        (type == "remote" || type == "rdp") && C.mfa[1] && !O.token
          ? "MFA rejected the login"
          : type == "write" && C.allow[1]
            ? "PLC write allow-list rejected the command"
            : type == "mail" && C.patch[1] && !O.zeroday
              ? "Hardened endpoint stopped the payload"
              : "";
    if (why) {
      done.blocked = 1;
      row(i, s, '<b class="ok">Blocked</b>', why);
      steps
        .slice(i + 1)
        .forEach((x, j) => row(i + 1 + j, x, "Not reached", "The chain broke at step " + (i + 1)));
      if (C.ids[1]) alerts.push(['<span class="wn">Medium</span>', "Blocked attempt: " + text]);
      result = `<b class="ok">Stopped at step ${i + 1}: ${why}.</b>`;
      draw();
      return;
    }
    const allowedBy =
      a == b
        ? "Traffic stays inside one zone, so no firewall sees it"
        : `${fw} rule ${ri + 1} allows port ${port}`;
    const gap =
      type == "mail"
        ? C.patch[1]
          ? "zero-day defeats patching"
          : "endpoint not hardened"
        : type == "rdp" || type == "remote"
          ? C.mfa[1]
            ? "attacker holds a stolen MFA token"
            : "MFA is off"
          : type == "write"
            ? "PLC accepts unauthenticated writes"
            : "the session looks like legitimate traffic";
    row(i, s, '<b class="bad">Succeeded</b>', `${allowedBy}; ${gap}.`);
    hit.add(b);
    if (C.ids[1] && (type == "write" || i > 0))
      alerts.push(
        type == "write"
          ? ['<b class="bad">Critical</b>', "Unauthorised process write"]
          : ['<span class="wn">High</span>', "Lateral movement into " + Z[b][0]],
      );
    if (++i < steps.length) {
      result = "Running: " + text;
      draw();
      timer = setTimeout(next, P.dly * 1000);
    } else {
      bad = steps.some((x) => x[3] == "write");
      if (bad) {
        done.succ = 1;
        eff = O.impact != "auto" ? O.impact : atk == "modem" ? "pv" : "pump";
      }
      result = `<b class="bad">All ${i} steps succeeded${bad ? ", process affected" : ", no process write"}.${C.ids[1] ? "" : " IDS was off, so no alert fired."}</b>`;
      draw();
    }
  };
  next();
}
document.addEventListener("click", (e) => {
  const b = e.target.closest("button");
  if (!b) return;
  const d = b.dataset;
  if (d.tab) tab = d.tab;
  else if ("del" in d) dev.splice(+d.del, 1);
  else if ("add" in d) {
    const n = $("#dn").value.trim();
    if (!n) return;
    const z = +$("#dz").value;
    dev.push({ n, z, ip: freeIp(z) });
  } else if ("newrule" in d) {
    R.push({ a: 1, b: 5, port: "502", act: "deny", on: true });
    reset();
  } else if ("rm" in d) {
    R.splice(+d.rm, 1);
    reset();
  } else if ("up" in d) {
    const i = +d.up;
    if (i) {
      [R[i - 1], R[i]] = [R[i], R[i - 1]];
      reset();
    }
  } else if ("default" in d) {
    R = DR();
    reset();
  } else if ("test" in d) {
    const a = +$("#ts").value,
      b = +$("#td").value,
      p = $("#tp").value.trim(),
      i = match(a, b, p);
    note = `${Z[a][0]} to ${Z[b][0]} port ${esc(p)}: <b class="${allowed(a, b, p) ? "ok" : "bad"}">${allowed(a, b, p) ? "allowed" : "denied"}</b> by ${i < 0 ? "the default deny" : "rule " + (i + 1)}.`;
  } else if ("addfw" in d) {
    R.push(
      d.addfw == "n"
        ? { a: 1, b: 2, port: "443", act: "deny", on: true }
        : { a: 2, b: 3, port: "502", act: "deny", on: true },
    );
    reset();
  } else if ("addstep" in d) {
    AT.custom[1].push([+O.sfrom, +O.sto, STEP[O.stype][0], O.stype]);
    reset();
  } else if ("popstep" in d) {
    AT.custom[1].pop();
    reset();
  } else if ("addf" in d) {
    const n = $("#fn").value.trim();
    if (!n) return;
    (V[O.ndev] = V[O.ndev] || []).push([esc(n), O.nsev, "Custom: define remediation"]);
  } else if ("scan" in d) scan = true;
  else if ("run" in d) {
    run();
    return;
  } else if ("reset" in d) reset();
  else return;
  draw();
});
document.addEventListener("change", (e) => {
  const d = e.target.dataset;
  if (d.r) {
    const v = e.target.value.trim().toLowerCase();
    if (d.k == "on") R[d.r].on = e.target.checked;
    else if (d.k == "port") {
      if (v == "any" || (/^\d+$/.test(v) && v > 0 && v < 65536))
        R[d.r].port = v == "any" ? v : String(+v);
    } else R[d.r][d.k] = d.k == "act" ? v : +v;
  } else if (d.net) NET[d.net].c = e.target.value.trim();
  else if (d.vlan) NET[d.vlan].v = +e.target.value;
  else if (d.ip) dev[d.ip].ip = e.target.value.trim();
  else if (d.ctl) C[d.ctl][1] = +e.target.checked;
  else if (e.target.id == "atk") {
    atk = e.target.value;
  } else return;
  reset();
  draw();
});
setInterval(() => {
  step();
  if (tab == "Process") $("#live").innerHTML = live();
}, 1000);
document.addEventListener("input", (e) => {
  const k = e.target.dataset.p;
  if (!k) return;
  P[k] = +e.target.value;
  $("#o_" + k).textContent = P[k];
});
document.addEventListener("change", (e) => {
  if ("sis" in e.target.dataset) {
    sis = e.target.checked;
    if (!sis) trip = false;
  }
});
document.addEventListener("change", (e) => {
  const k = e.target.dataset.o;
  if (!k) return;
  O[k] = e.target.type == "checkbox" ? e.target.checked : e.target.value;
  draw();
});
document.addEventListener("change", (e) => {
  const d = e.target.dataset;
  if (d.fw) FW[d.fw][2] = e.target.checked;
  else if ("srcs" in d) srcs = e.target.value;
  else return;
  reset();
  draw();
});
draw();
