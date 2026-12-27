# NetTrafiq

[English](README.md) | [繁體中文](README.zh-TW.md) | [简体中文](README.zh-CN.md) | [日本語](README.ja.md)

<p align="center">
  <img src="assets/hero.jpg" alt="NetTrafiq — Real-Time Network Visibility and Control" width="100%">
</p>

<p align="center">
  <a href="https://github.com/Symbol1001/NetTrafiq/releases/latest"><img src="https://img.shields.io/github/v/release/Symbol1001/NetTrafiq?style=flat-square&color=0ea5e9" alt="Release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/Symbol1001/NetTrafiq?style=flat-square&color=22c55e" alt="License"></a>
  <img src="https://img.shields.io/badge/platform-Windows-0078D4?style=flat-square" alt="Platform">
  <img src="https://img.shields.io/badge/stack-Rust%20%2B%20egui-f97316?style=flat-square" alt="Stack">
  <a href="https://github.com/Symbol1001/NetTrafiq/stargazers"><img src="https://img.shields.io/github/stars/Symbol1001/NetTrafiq?style=flat-square" alt="Stars"></a>
  <a href="https://github.com/Symbol1001/NetTrafiq/releases"><img src="https://img.shields.io/github/downloads/Symbol1001/NetTrafiq/total?style=flat-square&color=22c55e" alt="Downloads"></a>
</p>

<p align="center"><strong>Real-Time Network Visibility &amp; Control</strong><br>
Native Windows desktop · MIT · offline-first</p>

---

## Quick start

```powershell
cd desktop-windows
.\build.ps1
# Package: .\pack.ps1
```

Or download a prebuilt binary from **[Releases](https://github.com/Symbol1001/NetTrafiq/releases/latest)**.

License: **[MIT](LICENSE)** · Changelog: [`CHANGELOG.md`](CHANGELOG.md) · Details: [`desktop-windows/README.md`](desktop-windows/README.md)

---

## Why NetTrafiq?

Dozens of apps talk on the network in the background, yet users often only see “online / offline”—not **which process**, **which country or server**, or **how much bandwidth**. NetTrafiq brings that into one native Windows app:

1. **Visibility** — Live RX/TX waveforms, world connection map, today's summary & top-apps ranking, offline local DNS domain names, resizable tables, history stats  
2. **Control & C2 Guard** — Personal firewall (Defender sync), offline threat intel, Live Risk log, tray high-risk alerts, Watch Mode (Baseline Diff / App Track), plain-language daily report export  
3. **Native & lightweight** — Pure Rust + `egui`/`eframe` (**zero Python, zero WebView2**), dark/light themes, zh-TW / zh-CN / en / ja, optional start-with-Windows (`--minimized`)  
4. **Local-first** — 100% offline by default (even DNS cache lookup uses `DNS_QUERY_NO_WIRE_QUERY`); optional GeoIP / threat feeds; API only on `127.0.0.1`

---

## Screenshot

<p align="center">
  <img src="assets/screenshot-overview.png" alt="NetTrafiq v0.6.6 Windows Desktop Overview" width="100%">
</p>

---

## Repository layout

```text
.
├── assets/hero.jpg                 # README banner
├── assets/screenshot-overview.png  # Windows Desktop UI screenshot
├── desktop-windows/                # Native Windows GPU desktop app
├── docs/                # Architecture + API / policy specs
├── LICENSE
├── CHANGELOG.md
├── README.md            # English (this file)
├── README.zh-TW.md
├── README.zh-CN.md
└── README.ja.md
```

- [`docs/architecture.md`](docs/architecture.md)
- [`docs/api-and-policy.md`](docs/api-and-policy.md)

---

## Download transparency

NetTrafiq is **fully offline by default** (no background telemetry, no cloud upload; signature checks disable online revocation). Optional downloads (also under **Help → Download sources & data transparency…**):

| Category | File | Official HTTPS source | Local path | When |
| :--- | :--- | :--- | :--- | :--- |
| **Offline GeoIP** | **DB-IP City Lite** (`dbip-city-lite.mmdb`, CC BY 4.0) | `https://download.db-ip.com/free/dbip-city-lite-{YYYY-MM}.mmdb.gz` | `%LOCALAPPDATA%\NetTrafiq\geoip\dbip-city-lite.mmdb` | Manual; optional monthly reminder, no silent download |
| **Offline GeoIP** | **DB-IP ASN Lite** (`dbip-asn-lite.mmdb`, CC BY 4.0) | `https://download.db-ip.com/free/dbip-asn-lite-{YYYY-MM}.mmdb.gz` | `%LOCALAPPDATA%\NetTrafiq\geoip\dbip-asn-lite.mmdb` | ISP / ASN; same triggers |
| **C2 intel** | **abuse.ch Feodo Tracker** (`feodo-c2.txt`) | `https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt` | `%LOCALAPPDATA%\NetTrafiq\threat_intel\feodo-c2.txt` | Offline C2 IP match |
| **C2 intel** | **Spamhaus DROP** (`spamhaus-drop.txt`) | `https://www.spamhaus.org/drop/drop.txt` | `%LOCALAPPDATA%\NetTrafiq\threat_intel\spamhaus-drop.txt` | Malicious CIDR match |
| **C2 intel** | **Emerging Threats Compromised IPs** (`emerging-compromised.txt`) | `https://rules.emergingthreats.net/blockrules/compromised-ips.txt` | `%LOCALAPPDATA%\NetTrafiq\threat_intel\emerging-compromised.txt` | High-risk host match |

Besides those user-confirmed downloads, NetTrafiq contacts the network only when you ask:

| Action | Source | When |
| :--- | :--- | :--- |
| Public IP | `https://api.ipify.org/`, then `https://icanhazip.com/` | Click the Public IP refresh icon |
| Update check | `https://api.github.com/repos/Symbol1001/NetTrafiq/releases/latest` | Help menu or About; optional 7-day reminder, no auto-install |

> **Promise:** default operation stays offline. Optional dataset downloads, Public IP, and update checks run only after you trigger them or confirm a reminder.

---

## License

Source code is released under the **[MIT License](LICENSE)**.

## Data attribution

- **Offline IP geolocation:** [IP Geolocation by DB-IP](https://db-ip.com) ([CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)); MaxMind GeoLite2 `.mmdb` also supported.
- **Offline C2 / malicious IP lists:** [abuse.ch Feodo Tracker](https://feodotracker.abuse.ch/), [Spamhaus DROP](https://www.spamhaus.org/drop/), [Emerging Threats](https://rules.emergingthreats.net/).
- **World map vectors:** [Natural Earth](https://www.naturalearthdata.com/) (Public Domain).
