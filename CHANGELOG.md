# Changelog

All notable changes to this project are documented in this file.

## [0.6.2] — 2026-12-15

### Windows (`desktop-windows`)

- **Check for updates**: Help / About can query GitHub Releases; notify and open the Release page (no auto-download; default stays offline).
- **Optional reminder**: settings toggle for periodic update checks (default off).
- **Elevation hub** (Security & Control): single place for admin features (TCP EStats, firewall, kill TCP / terminate) — relaunch as Administrator or sync Deny rules to Defender via one-shot UAC.
- **IPv6 TCP traffic**: non-LISTEN IPv6 TCP metered with `GetPerTcp6ConnectionEStats` (parity with IPv4 EStats).
- **Offline databases**: missing/stale GeoIP or threat intel only opens a reminder modal — no silent downloads; Security Watch uses the sidebar Offline-DB entry.
- **Top bar**: `Hostname` / `LAN IP` / `Public IP` (default `-`; click the 6pt spinning glyph to probe — no automatic outbound).
- **Firewall policy**: Windows links to Defender by default; Deny → `NetTrafiq_*` (app path + remote IP/CIDR). Policy page shows link / OS-firewall status only (no “enable active blocking” checkbox). Admin start checks and tries to turn the OS firewall on. Opt out with `NETTRAFIQ_ENFORCE=0`.
- **Icon**: radar / globe + traffic waveform refresh; legacy dual-waveform kept under `assets/legacy` and `icons/legacy`.

## [0.6.1] — 2026-12-15

### Windows (`desktop-windows`)

- **偵測加深**：首次外連、短時間多目標、隧道／異常埠、低信任簽章、父程序鏈（均可在安全頁開關）。
- **半自動反應**：Critical C2「立即封鎖此 IP」、建議封鎖、批次 Track／封鎖／清除；仍需一次點擊，預設不自動寫入 Defender。
- **信任／降噪 allowlist**：信任 App／IP，寫入 `settings.json`。
- **今日安全摘要**與一日報告匯出（UTF-8 BOM CSV + Markdown）。
- **情資新鮮度**：顯示筆數、年齡、SHA-256；超過 7 天黃字提醒（不自動外連）。

## [0.6.0] — 2026-12-15

### Windows (`desktop-windows`)

- **安全監看**拆成「即時風險」與「監看模式」子頁。
- **即時風險**：累積式 Tracking Log（時間欄、新→舊、可清除）。
- **監看模式**：基線差異（Baseline Diff）與單一應用（App Track）；資料寫入 `watch.db`；可匯出 CSV。
- **即時連線**快速政策／右鍵新增「追蹤」，切入監看模式單一應用。
- IPv4 TCP EStats 每連線／每程序流量、本機 API 預設關閉＋權杖、安裝／卸載腳本與可選 Authenticode 打包流程。
- 授權 **MIT**；文件與架構／API 規格一併對齊。
