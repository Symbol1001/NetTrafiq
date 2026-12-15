# NetTrafiq（Real-Time Network Visibility & Control）架構規格

> 本公開倉庫僅包含 Windows 桌面版（`desktop-windows/`）。

## 核心原則
1. **單一可維護桌面產品**：Windows 原生 GPU 桌面版（純 Rust + `egui`/`eframe`，零 WebView2）。
2. **本機優先**：採集、SQLite、`PolicyEngine`、GeoIP、威脅情資與 UI 皆在本機；可選本機 HTTP 僅綁定 `127.0.0.1`。
3. **安全監看**：即時風險 Tracking Log + 監看模式（Baseline Diff／App Track，`watch.db`）。

## Windows 桌面版要點

| 面向 | `desktop-windows/` |
| :--- | :--- |
| **系統採集來源** | Win32 IP Helper API + `QueryFullProcessImageNameW` / Toolhelp32；IPv4 TCP EStats 每連線流量 |
| **本機資料目錄** | `%LOCALAPPDATA%\NetTrafiq\`（自動移轉舊版 `netmon-desktop`） |
| **系統匣與桌面整合** | 純 Rust GPU App Shell、系統選單列、可選懸浮網速條、System Tray、Win32 單實例 |
| **離線安全與地理資料** | 離線 GeoIP + C2 威脅 IP；`WinVerifyTrust`；即時風險 Tracking Log + 監看模式（`watch.db`） |
| **發行格式** | 可攜式 `NetTrafiq.exe` / `.zip`（可選 `install.ps1`／`uninstall.ps1`） |
| **防火牆執行層** | 預設連動 Windows Defender Firewall（`Deny` → `NetTrafiq_*`；`NETTRAFIQ_ENFORCE=0` 可關）+ `SetTcpEntry` |

## 模組邊界（`desktop-windows/src`）

- `collector` — Win32 採集與連線／介面快照
- `security` — 威脅情資、簽章快取、風險評分
- `watch` — 監看模式 Session／端點／事件（SQLite）
- `policy` / `enforce` — 規則引擎與防火牆／TCP／程序控制
- `geoip` / `geoip_download` — 離線地理與下載管理
- `storage` — 流量歷史 SQLite
- `api` / `control` — 本機引擎與可選 REST
- `ui` — egui App Shell（含 `security_view`、`connections`）
