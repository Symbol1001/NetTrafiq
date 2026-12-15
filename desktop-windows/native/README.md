# NetTrafiq Windows Native Extensions (`desktop-windows/native/`)

此目錄專放 Windows 平台原生的系統整合擴充元件：

- **目前主動防火牆層**（`src/enforce.rs` + `src/elevate.rs`）：
  - 主介面維持一般權限；寫入／清除 Windows Defender Firewall 的 `NetTrafiq_*` 規則、以及 `SetTcpEntry` 中斷 IPv4 TCP，皆可透過同 exe 的短生命週期 UAC 提權幫手（`--elevate-helper --cmd-file …`）完成。
  - 封鎖粒度為 **應用程式路徑 + 遠端 IP/CIDR**；`SetTcpEntry` **僅涵蓋 IPv4 TCP**。
  - 關閉連動（或卸載）時會清除 `NetTrafiq_*` 規則；一般結束程式則保留規則。
- **未來進階擴充（Windows Filtering Platform / WFP Callout）**：預留透過提權 Windows Service + Authenticode 簽章與 Named Pipe 同步封包層過濾規則。在簽章與服務模型就緒前，請繼續使用 Defender Firewall 規則同步路徑。
