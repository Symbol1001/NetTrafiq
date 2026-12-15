# NetTrafiq Windows Native Extensions (`desktop-windows/native/`)

此目錄專放 Windows 平台原生的系統整合擴充元件：

- **目前防火牆層**（`src/enforce.rs` + `src/elevate.rs`）：
  - Windows **預設連動** Defender：`Deny` → `NetTrafiq_*`。寫入／清除規則與 `SetTcpEntry` 中斷 IPv4 TCP，可由管理員進程直接執行，或同 exe 短生命週期 UAC 幫手（`--elevate-helper --cmd-file …`）。
  - 封鎖粒度為 **應用程式路徑 + 遠端 IP/CIDR**；`SetTcpEntry` **僅涵蓋 IPv4 TCP**。
  - 程式結束時清除 `NetTrafiq_*`；除錯可設 `NETTRAFIQ_ENFORCE=0` 關閉連動。
- **未來進階擴充（Windows Filtering Platform / WFP Callout）**：預留透過提權 Windows Service + Authenticode 簽章與 Named Pipe 同步封包層過濾規則。在簽章與服務模型就緒前，請繼續使用 Defender Firewall 規則同步路徑。
