# ICS/OT Cyber Range

A browser-based training simulator for industrial control system security. Everything is simulated; no network traffic is generated.

## Features

- Purdue model zones, editable devices, VLANs and IP addressing
- Firewall policy with first match and default deny, North NGFW and South OT firewall
- Attack scenarios and a custom builder, mapped to MITRE ATT&CK for ICS
- Mock vulnerability scanning, step-by-step attack log and alerts
- Tank and PV process model with simplified SunSpec points
- Guided exercises

## Run

Open `index.html` in a modern browser. To host it, enable GitHub Pages for the repository's main branch.

## Layout

    index.html      page
    css/style.css   styles
    js/app.js       model, simulation and interface

## Limitations

This is a teaching model. It does not implement real protocols, and its findings, physics and IEC 62443-inspired checks are simplified. State is lost on reload.

## License

MIT
