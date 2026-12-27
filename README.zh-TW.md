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

<p align="center"><strong>即時網路流量可視化與個人連線控管</strong><br>
Windows 原生桌面版 · MIT · 本機優先離線</p>

---

## 快速開始

```powershell
cd desktop-windows
.\build.ps1
# 打包：.\pack.ps1
```

亦可至 **[Releases](https://github.com/Symbol1001/NetTrafiq/releases/latest)** 下載預編譯執行檔。

授權：**[MIT](LICENSE)** · 變更紀錄：[`CHANGELOG.md`](CHANGELOG.md) · 詳細說明：[`desktop-windows/README.md`](desktop-windows/README.md)

---

## 為什麼選 NetTrafiq？

背景程式隨時在收發資料，使用者卻常只看到「有連網／沒連網」。NetTrafiq 把下列能力收進單一原生 Windows 應用：

1. **可視化** — 即時 RX/TX 波形、世界連線地圖、今日狀態摘要與應用流量排行、本機離線 DNS 網域顯示、可拖曳欄位表格、歷史統計  
2. **控管與 C2 防線** — 個人防火牆（Defender 連動）、離線威脅情資、即時風險紀錄、系統匣高風險通知、監看模式（基線差異／單一應用）、白話今日報告匯出  
3. **原生輕量** — 純 Rust + `egui`/`eframe`（**零 Python、零 WebView2**），深淺主題，繁中／簡中／英／日，可選手動開啟開機啟動並縮至系統匣  
4. **本機優先** — 預設 100% 離線（連 DNS 快取解析皆不發送封包）；可選 GeoIP／威脅情資；API 僅綁定 `127.0.0.1`

---

## 應用程式畫面

<p align="center">
  <img src="assets/screenshot-overview.png" alt="NetTrafiq v0.6.7 Windows 桌面版總覽畫面" width="100%">
</p>

---

## 倉庫結構

```text
.
├── assets/hero.jpg
├── assets/screenshot-overview.png
├── desktop-windows/
├── docs/
├── LICENSE
├── CHANGELOG.md
├── README.md / README.zh-TW.md / README.zh-CN.md / README.ja.md
```

- [`docs/architecture.md`](docs/architecture.md)
- [`docs/api-and-policy.md`](docs/api-and-policy.md)

---

## 外部下載與網路透明聲明

預設 **100% 純離線**（零背景遙測、零雲端回傳；簽章驗證停用線上撤銷查驗）。可選下載見下表（程式內「說明 → 下載來源與資料透明聲明」亦可查閱）：

| 類別 | 檔案 | 官方來源 | 本機路徑 | 時機 |
| :--- | :--- | :--- | :--- | :--- |
| **離線 GeoIP** | DB-IP City Lite（CC BY 4.0） | `https://download.db-ip.com/free/dbip-city-lite-{YYYY-MM}.mmdb.gz` | `%LOCALAPPDATA%\NetTrafiq\geoip\` | 手動；可選每月提醒，不會靜默下載 |
| **離線 GeoIP** | DB-IP ASN Lite（CC BY 4.0） | `https://download.db-ip.com/free/dbip-asn-lite-{YYYY-MM}.mmdb.gz` | 同上 | ISP／ASN |
| **C2 情資** | Feodo／Spamhaus／Emerging Threats | 見英文版完整 URL | `%LOCALAPPDATA%\NetTrafiq\threat_intel\` | 手動確認後下載；可選到期提醒 |

除上述由你確認的下載外，只有你主動操作時才會再連外：點 Public IP 旋轉圖標會查詢公網 IP；說明選單或關於視窗可手動檢查 GitHub Releases（可選每 7 天提醒，不自動下載安裝）。

> **承諾：** 預設維持離線。資料庫下載、Public IP 與更新檢查都只在你觸發或確認提醒後進行。

---

## 授權

**[MIT License](LICENSE)**

## 資料致謝

- [DB-IP](https://db-ip.com)（CC BY 4.0）、[Feodo](https://feodotracker.abuse.ch/)、[Spamhaus DROP](https://www.spamhaus.org/drop/)、[Emerging Threats](https://rules.emergingthreats.net/)、[Natural Earth](https://www.naturalearthdata.com/)（Public Domain）
