# NetTrafiq Windows Native Extensions (`desktop-windows/native/`)

此目錄專放 Windows 平台原生的系統整合擴充元件：

- **目前主動防火牆層**（`src/enforce.rs` + `src/elevate.rs`）：
  - **寫入／清除** Windows Defender Firewall 的 `NetTrafiq_*`、以及編輯封鎖政策，需**以系統管理員身分執行**整支程式（非管理員唯讀；請至「提升權限」重啟）。
  - `SetTcpEntry` 中斷 IPv4 TCP／結束程序：管理員進程直接執行；非管理員時可另走短生命週期 UAC 幫手（`--elevate-helper --cmd-file …`）。
  - 封鎖粒度為 **應用程式路徑 + 遠端 IP/CIDR**（或程式整檔外連 `RemoteIP=Any`）；`SetTcpEntry` **僅涵蓋 IPv4 TCP**。
  - 關閉連動（或卸載）時會清除 `NetTrafiq_*` 規則；一般結束程式則保留規則。
- **未來進階擴充（Windows Filtering Platform / WFP Callout）**：預留透過提權 Windows Service + Authenticode 簽章與 Named Pipe 同步封包層過濾規則。在簽章與服務模型就緒前，請繼續使用 Defender Firewall 規則同步路徑。
