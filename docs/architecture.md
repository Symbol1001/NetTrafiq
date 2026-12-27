# NetTrafiq（Real-Time Network Visibility & Control）架構規格

> **公開開源暫存**：[`NetTrafiq/`](../NetTrafiq/README.md)（目前僅 Windows 桌面版）。  
> 本文件為工作區規格；下表其餘平台為私有開發中，**不進 `NetTrafiq/`**。

## 核心原則
1. **零跨目錄程式碼依賴**：各平台目錄各自完全獨立，修改任一版本不會破壞其他版本，且任一目錄都能隨時單獨拆出為獨立 Git 倉庫。
2. **Python TUI（尚未開源）** 走終端機與多主機監控路線：單機 TUI、純 CLI、多主機 HTTP 彙整 Server 以及遠端回報 Agent。
3. **Desktop 走零 Python 原生路線**：公開釋出之 Windows 版為純 Rust + `egui`/`eframe`（零 WebView2）；macOS／Linux 規劃同為原生桌面（尚未公開開源），內嵌該作業系統專屬採集器、SQLite（`rusqlite` bundled）、`PolicyEngine`、GeoIP 與僅綁定 `127.0.0.1` 的本機 HTTP 伺服器。

## 三大 Desktop 平台差異對照

| 面向 | `desktop-macos/` | `desktop-linux/` | `desktop-windows/` |
| :--- | :--- | :--- | :--- |
| **系統採集來源** | `netstat -ibn`、`ifconfig -a`、`netstat -anv`（含 `rxbytes`/`txbytes`）、`lsof` + `ps` + `proc_pidpath` | `/proc/net/dev`、`/sys/class/net/*`、`/proc/net/tcp*`/`udp*`、`/proc/<pid>/fd`、`ss -tin` | Win32 IP Helper API（`GetIfTable2`、`GetAdaptersAddresses`、`GetExtendedTcpTable`、`GetExtendedUdpTable`）+ `QueryFullProcessImageNameW` / Toolhelp32（零子行程） |
| **本機資料目錄** | `~/Library/Application Support/NetTrafiq/`（自動移轉舊版 `netmon-desktop`） | `~/.local/share/netmon-desktop/` | `%LOCALAPPDATA%\NetTrafiq\`（自動移轉舊版 `netmon-desktop`） |
| **系統匣與桌面整合** | 純 Rust GPU 原生 App Shell（炭黑深色／白天主題 + 四國語言）+ Menu Bar 即時網速 + 可選懸浮網速條 + flock 單實例 | AppIndicator / StatusNotifier、systemd user unit | 純 Rust GPU 原生 App Shell（炭黑深色／白天主題 + 四國語言）、系統選單列、可選懸浮網速條、System Tray Tooltip、Win32 單實例保護（無黑窗閃爍） |
| **離線安全與地理資料** | 100% 離線 GeoIP（`.mmdb`）+ 離線 C2 威脅 IP 統一管理與可選定期更新；離線 `codesign` 簽章檢查；安全監看含即時風險 Tracking Log 與監看模式（Baseline Diff／App Track，`watch.db`） | 本地快取 | 100% 離線 GeoIP（`.mmdb`）+ 離線 C2 威脅 IP（Feodo/Spamhaus/Emerging）統一管理與可選定期更新；離線 `WinVerifyTrust`（PE + Catalog）；安全監看含即時風險 Tracking Log、監看模式（Baseline Diff／App Track，`watch.db`）與**信任清單**（僅降 Live Risk） |
| **發行格式** | `NetTrafiq.app`、`.dmg`、`.zip` | `.AppImage`、`.deb` | 單一原生可攜式 `NetTrafiq.exe` / `.zip` |
| **防火牆執行層** | `NEFilterDataProvider` stub（未來 Swift System Extension + XPC；目前 fail-open）+ `kill(SIGTERM)` 終止程序 | `nftables` / eBPF（`polkit` + `CAP_NET_ADMIN` helper） | 預設連動 Windows Defender Firewall（`Deny` → `NetTrafiq_*`；結束後保留；`NETTRAFIQ_ENFORCE=0` 可關）+ **管理員進程**寫入政策 + 可選 UAC 幫手（僅中斷 TCP／結束程序）+ `SetTcpEntry` + 未來 WFP Callout |

公開 Windows 桌面版目前為 `0.6.7`（採滿版貼邊 Split-Pane 原生介面、Ghost 無框工具列與全 7 分頁收斂）。透過 Win32 `dnsapi.dll`（`DNS_QUERY_NO_WIRE_QUERY`）與系統 `hosts` 檔離線解析本機 DNS 快取，連線列顯示 `網域 (IP:Port)`、地理位置與 ISP，政策庫支援 `remote_domain` 自動帶入與精確／萬用字元比對。總覽頁提供今日狀態摘要與今日應用排行，歷史頁支援依應用排行，安全防護頁提供技術／白話兩種今日報告匯出與系統匣高風險通知，工具選單提供預設關閉之開機自動啟動（`--minimized`）。資料表採短欄固定、長文字欄依視窗寬度分配。本機 API 預設關閉，啟用後需權杖。離線資料庫到期只提醒，由使用者確認後才下載。
