# Changelog

All notable changes to this project are documented in this file.

## [0.6.0] — 2026-12-15

### Windows (`desktop-windows`)

- **安全監看**拆成「即時風險」與「監看模式」子頁。
- **即時風險**：累積式 Tracking Log（時間欄、新→舊、可清除）。
- **監看模式**：基線差異（Baseline Diff）與單一應用（App Track）；資料寫入 `watch.db`；可匯出 CSV。
- **即時連線**快速政策／右鍵新增「追蹤」，切入監看模式單一應用。
- IPv4 TCP EStats 每連線／每程序流量、本機 API 預設關閉＋權杖、安裝／卸載腳本與可選 Authenticode 打包流程。
- 授權 **MIT**；文件與架構／API 規格一併對齊。
