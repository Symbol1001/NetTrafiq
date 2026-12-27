# NetTrafiq — Real-Time Network Visibility & Control（Windows 純原生 GPU 桌面版）

完全獨立的 **Windows 原生 GPU 桌面應用程式**（**100% 純 Rust + `egui`/`eframe` + Win32 IP Helper / Process API**），**零 Python、零 Node.js、零 WebView2 依賴**，單一可執行檔即可直接執行。

用途：讓一般人與資訊從業人員都能看懂本機連線、發現可疑外連，並做個人防護。上手路徑：總覽 → 即時連線 → 安全防護 → 追蹤／封鎖。

授權：**[MIT](../LICENSE)** · 版本：`0.6.6` · 變更紀錄：[../CHANGELOG.md](../CHANGELOG.md)

公開 `v0.6.6` 提供 `NetTrafiq-windows-x64-portable.zip`、`NetTrafiq.exe`、`install.ps1`、`uninstall.ps1`。這個公開包沒有 Authenticode 簽章，第一次執行時 SmartScreen 可能會警告。

## 特色
- **真正原生 Windows GPU 介面（告別 WebView2）**：
  - 移除 WebView2 與網頁殼層，UI 直接從記憶體零拷貝讀取採集引擎資料，低記憶體佔用且無 DOM 閃爍。
  - **現代化 App Shell 介面、炭黑深色／白天雙主題與四國語言即時切換**：
    - 採用左側分組導覽側邊欄（即時監控／安全防護）搭配純向量 GPU 圖示、左側色條 KPI 卡片與視窗彈出背景遮罩（Modal Scrim）；頂部採兩列配置，主機資訊以獨立的 **`Hostname: xxx | LAN IP: xxx | Public IP: - | OS: xxx`** 資訊列呈現（Public IP 預設不探測，點 8pt 旋轉圖標才查詢），即使縮至最小視窗寬度（`980px`）也絕不重疊。
    - 支援 **炭黑石墨深色模式（Dark）**（中性低彩度 Windows Fluent / Linear 風格，無高飽和霓虹刺眼感）與 **白天模式（Light）** 一鍵即時切換（全介面、世界地圖、即時波形、歷史圖表與桌面懸浮網速條同步套用，雙模式皆符合 WCAG AA 對比標準），並自動持久化至 `%LOCALAPPDATA%\NetTrafiq\settings.json`。
    - 支援 **繁體中文（zh-TW）／简体中文（zh-CN）／English（en）／日本語（ja）** 四國語言免重啟即時切換（內建 Windows 中日文字型 fallback 堆疊）。
    - 全頁式資料表格統一規範：**表頭與資料一致靠左對齊**、短欄固定、長文字欄依視窗可用寬度按權重分配；視窗明顯變寬或變窄時重新分配，欄位仍可手拖拉寬（超過視窗自動啟用水平捲動）。表格寬度自動撐滿並跟隨視窗縮放（無多餘雙層外框），且所有同行按鈕、下拉選單、標籤與輸入框均嚴格對齊 Y 軸。
  - **Windows 原生系統選單列與快捷鍵**：內建 `檔案`、`編輯`、`檢視`、`工具`、`說明` 選單，支援匯出即時連線為 CSV、開啟本機資料夾、於「**說明 (H) → 下載來源與資料透明聲明...**」即時查閱所有下載項目與來源 URL、`Ctrl+1~7` 快速切頁（對齊側邊欄由上到下）、`Ctrl+H` 縮至系統匣、`Ctrl+Q` 結束。
  - **可選桌面懸浮網速小視窗（Always-on-Top Floating Speed Bar）**：預設關閉，可於選單列、工具列或系統匣一鍵開啟；無邊框半透明置頂迷你條即時顯示 `↓ RX` / `↑ TX`、迷你 GPU 波形與連線數，並同步主視窗之深淺主題與語言設定；主視窗縮至系統匣後仍可持續互動與雙擊還原主視窗。
  - **60fps 互動式向量世界地圖與即時波形**：預設以本機所在位置為顯示中心，支援以滑鼠游標為中心縮放（`1.0x`～`12.0x`）、1:1 拖曳平移、左右 ±180° 無縫循環、最短路徑跨洋弧線與城市點擊篩選。
  - **總覽今日摘要與應用流量排行**：總覽頁頂部提供可點擊的「今日狀態一句話摘要列」（整體狀態、首次外連數、C2／高風險命中、最耗流量應用）；右下卡片可於「連線地區」與「今日應用排行（Top 10）」間切換，並提供一鍵篩選或追蹤。歷史分頁亦支援「依時間區段／依應用排行（今日／近 7 天）」切換。
  - **虛擬化高頻連線表格與原生右鍵選單**：支援風險等級標記（C2 高危／高風險／留意／正常）、欄位寬度拖曳調整、表頭點擊排序、凍結列表、可疑連線篩選與一鍵「重設篩選」；**快速政策**可一鍵**追蹤**／允許／封鎖；右鍵亦可**追蹤**、開啟程式位置、中斷 IPv4 TCP（`SetTcpEntry`，可經 UAC 提權幫手）、終止程序、複製 IP／路徑或建立規則。「追蹤」會切到「安全防護 → 監看模式 → 單一應用」。
  - **IPv4／IPv6 TCP 每連線／每程序流量（EStats）**：對既有 Socket 啟用 `SetPerTcpConnectionEStats`／`GetPerTcpConnectionEStats`（及 IPv6 對應 API），連線表顯示即時 ↓/↑；UDP／Listen 標示「未量測」。量測結果依 `app_path` 寫入 SQLite（`app_hourly_traffic`，保留 7 天；網卡小時彙總保留 90 天）。
  - **100% 離線本機網域名稱解析（`remote_domain`）**：透過 Win32 `dnsapi.dll`（`DnsGetCacheDataTable` + `DnsQuery_W` 搭配 `DNS_QUERY_NO_WIRE_QUERY`）與系統 `hosts` 檔讀取本機 DNS 快取（嚴格零外連），連線列直接顯示 `網域 (IP:Port)` 並支援網域搜尋與排序；政策規則自動帶入並支援精確／萬用字元（如 `*.github.com`）網域比對。
  - **安全防護（「安全防護」分頁，含即時風險／監看模式／信任清單）**：
    - **離線 C2 威脅情資比對與到期提醒**：透過統一的「下載 / 更新離線資料庫」視窗一鍵下載免費開源清單（abuse.ch Feodo C2、Spamhaus DROP、Emerging Threats）或自訂放入 `.txt/.cidr` 至 `%LOCALAPPDATA%\NetTrafiq\threat_intel\`；可選開啟定期提醒（1 / 3 / 7 天），到期或缺檔只跳出視窗由使用者確認，不會靜默下載。
    - **離線數位簽章與高風險行為偵測**：透過 Win32 `WinVerifyTrust`（同時驗證 PE 內嵌簽章與 Windows `.cat` Catalog 簽章，並嚴格停用線上撤銷查驗，零外連）自動辨識無數位簽章程式、高風險目錄（`Temp`、`Downloads`、`node_modules`、`Users\Public`）、腳本工具（`powershell`/`python`/`node` 等）與常見 C2 異常埠外連。
    - **深度偵測**（可關）：首次外連、短時間多目標、隧道／異常埠、低信任簽章、父程序鏈。
    - **高風險通知**（可關，預設開啟）：主視窗縮到系統匣後，只在 Critical 或首次外連時發出系統匣氣泡。追蹤或封鎖仍需你從系統匣選單或主視窗橫幅確認；封鎖仍需管理員。
    - **即時風險（Tracking Log）**：累積 Medium 以上風險偵測為紀錄（時間欄在前、新→舊排序）；連線消失後仍保留一段時間；可清除；支援追蹤／中斷／封鎖／結束程序。
    - **信任清單**：可檢視／移除已信任 App／IP（僅降低 Live Risk 噪音；**不是**防火牆 Allow，也不會解除 Deny）。`app_path` 比對不分大小寫。
    - **今日安全摘要**可匯出技術向 Markdown／UTF-8 BOM CSV，以及一般人易讀的**白話今日安全報告（`.md`）**至 `reports/`。情資列顯示筆數、年齡與 SHA-256；超過 7 天以黃字提醒，不自動下載。
    - **監看模式**含兩種子模式（執行中會鎖定目前種類）：
      - **基線差異（Baseline Diff）**：鎖定目前連線為乾淨基線，只列出監看期間新出現的連網程式與陌生外連。
      - **單一應用（App Track）**：選擇程式後完整記錄其外連、埠口、地理／ISP 與風險原因；可從即時風險、即時連線或總覽排行一鍵進入。
    - 監看資料寫入 `%LOCALAPPDATA%\NetTrafiq\watch.db`；端點可匯出 UTF-8 BOM CSV；表格欄位皆可拖曳拉寬。
  - **Defender 連動與提權切換**：Windows 預設將 `Deny` 政策同步為 **Windows Defender Firewall** 的 `NetTrafiq_*` 規則（應用程式路徑 + 遠端 IP/CIDR）；政策頁只顯示連動／系統防火牆狀態（無需勾選啟用）。管理員啟動會檢查並嘗試開啟系統防火牆；非管理員僅可監看；封鎖／修改防火牆政策需至「提升權限」以管理員重啟。**結束程式後仍保留** `NetTrafiq_*`（卸載或關閉連動時才清除）。啟動時若 `NetTrafiq_*` 數量與本機 Deny 紀錄不一致，**以防火牆規則為準**匯入政策庫。除錯可設 `NETTRAFIQ_ENFORCE=0` 關閉連動。
  - **完整單機監控分頁**：總覽、即時連線、網卡、歷史、提升權限、安全防護、防火牆政策。順序與 `Ctrl+1~7` 相同。
  - **可選開機自動啟動（預設關閉）**：支援 `--minimized`／`--tray` 啟動參數；使用者可於「工具」選單自行勾選「開機時自動啟動並縮至系統匣」（讀寫目前使用者之 `HKCU\...\Run`，絕不預設開啟）。
- **純 Win32 API 零子行程採集**：
  - 網卡與 64 位元流量計數：`GetIfTable2` + `GetAdaptersAddresses`（以 `InterfaceLuid` 關聯，自動排除 NDIS Filter 重複計數）。
  - TCP / UDP 連線表：`GetExtendedTcpTable`、`GetExtendedUdpTable`（IPv4/IPv6，`*_OWNER_PID`）。
  - 程序名稱與完整執行檔路徑（`app_path`）：`OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` + `QueryFullProcessImageNameW`（含 5 秒 PID 快取），受保護系統程序自動 fallback 至 `CreateToolhelp32Snapshot`。
  - OS 版本偵測：透過 `RegGetValueW` 讀取真實 Windows 版本（自動修正 Windows 11 Build ≥ 22000 登錄檔標示）。
- **原生系統匣與單實例保護**：
  - Windows System Tray 系統匣圖示、即時網速 Tooltip（`↓ RX ↑ TX`）、左鍵還原、關閉按鈕縮至系統匣、右鍵快速開關懸浮網速條與結束程式。系統匣常駐時可對最近一次高風險通知選擇追蹤或封鎖。
  - 純 Win32 Named Mutex 單實例保護，重複啟動會自動喚醒既有視窗。
- **100% 本機離線 GeoIP 與統一離線資料庫管理（零背景外連）**：
  - 徹底移除任何對外 HTTP 查詢（零 `ip-api.com` 外連），改以 Rust `maxminddb`（`mmap`）直接讀取本機 `.mmdb` 資料庫（相容 **DB-IP City/ASN Lite** 與 **MaxMind GeoLite2-City/ASN**），零延遲解析國家、城市、座標與 ISP/ASN。
  - 自動搜尋 `%LOCALAPPDATA%\NetTrafiq\geoip\`、執行檔旁 `geoip\`；首次啟動若未偵測到 `.mmdb`，**程式內會主動彈出統一的「下載 / 更新離線資料庫」視窗**，可一次或分別下載 **GeoIP** 與 **威脅 IP 情資**（內建 Windows WinHTTP 串流進度條、取消與自動解壓熱重載；不下載則維持 100% 純離線）。
  - 兩類離線資料庫皆支援**可選到期提醒**（預設關閉：GeoIP 每月初、威脅 IP 每 1 / 3 / 7 天；背景每小時檢查是否到期）。到期或缺檔時只跳出提醒視窗，**不會靜默下載**，需使用者手動確認。亦可隨時自訂本機地圖中心座標。
  - **檢查更新**（說明 → 檢查更新…／關於視窗）：向公開 GitHub `Symbol1001/NetTrafiq` Releases 查詢。目前最新發行是 Windows 桌面版 `v0.6.6`。有新版時告知並可開啟 Release 頁（不自動下載安裝；預設不連外，可選每 7 天提醒）。
- **本機持久化資料與可選 REST API**：
  - 資料儲存於 `%LOCALAPPDATA%\NetTrafiq\`（`traffic.db`、`policy.db`、`watch.db`、`settings.json`、`origin.json`、`api_token.txt`、`geoip\*.mmdb`、`threat_intel\*.txt`、`exports\*.csv`、`reports\`；若偵測到舊版 `%LOCALAPPDATA%\netmon-desktop\` 會自動移轉既有資料庫）。
  - **本機 REST API 預設關閉**（`127.0.0.1:8765`）；於「檢視」選單勾選或設 `NETTRAFIQ_HTTP=1` 啟用。啟用後除 `/`、`/desktop`、`/api/v1/health` 外需 Bearer／`X-NetTrafiq-Token`（權杖檔預設僅目前使用者可讀寫）。`/` 與 `/desktop` 回 JSON 端點清單，主 UI 不走這條。
  - 主題可跟隨 Windows「應用程式深淺色」；縮至系統匣且未開懸浮條時停止 GPU 重繪，採集維持約 1 秒一次。
- **防火牆執行層**：內建 `WindowsWfpEnforceService`，預設連動 Defender（`Deny` → `NetTrafiq_*`）。**寫入／編輯封鎖政策需管理員進程**（非管理員唯讀）；中斷 TCP／結束程序在非管理員時可能另彈 UAC 幫手；`SetTcpEntry` 僅 IPv4 TCP。結束後保留 `NetTrafiq_*`（卸載／關閉連動才清除）。`native/` 預留未來 WFP Callout。
- **發行／安裝**：`.\pack.ps1` 產出可攜式 exe／ZIP，若設定 `NETTRAFIQ_SIGN_CERT` 會以 `signtool` 做時間戳 Authenticode 簽章；同目錄附 `install.ps1`／`uninstall.ps1`。`install.ps1` 會把程式裝到 `%LOCALAPPDATA%\NetTrafiq\app\` 並建立開始功能表捷徑，同時提示可自行把捷徑複製到 Startup。程式不會自動開啟開機啟動。卸載會嘗試清掉防火牆規則與捷徑。

## Authenticode 程式碼簽章（發行用）

網站用的 **SSL／TLS 憑證不能**用來簽 `NetTrafiq.exe`；需向 CA 申請 **Code Signing**（OV／EV）憑證。私鑰須存放於符合規範的硬體 token／HSM／雲端簽署服務。

```powershell
# 方式 A：PFX（可選密碼）
$env:NETTRAFIQ_SIGN_CERT = "C:\path\to\codesign.pfx"
$env:NETTRAFIQ_SIGN_PASSWORD = "your-pfx-password"

# 方式 B：Windows 憑證存放區指紋（sha1 thumbprint）
$env:NETTRAFIQ_SIGN_CERT = "ABCDEF0123456789..."

# 可選時間戳（預設 DigiCert）
# $env:NETTRAFIQ_TIMESTAMP_URL = "http://timestamp.digicert.com"

.\pack.ps1
Get-AuthenticodeSignature .\dist\NetTrafiq.exe   # Status 應為 Valid
```

未設定 `NETTRAFIQ_SIGN_CERT` 時會跳過簽章。目前公開的 `v0.6.6` 就是未簽章建置。本機測試可用自簽 Code Signing 憑證；之後的公開發行請使用 CA 核發之正式憑證（一般 SSL 憑證無效）。

## 建置依賴（Windows 10 / 11）
- **Visual Studio 2022 Build Tools（MSVC C++ + Windows SDK）**：
  ```powershell
  winget install --id Microsoft.VisualStudio.2022.BuildTools -e --override "--passive --wait --norestart --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
  ```
- **Rust (`stable-x86_64-pc-windows-msvc`)**（不需 Node.js、不需 WebView2、不需 Python）

## 建置與執行（PowerShell）
腳本會自動將 `%USERPROFILE%\.cargo\bin` 補入目前視窗的 `PATH`。

```powershell
# （可選）命令列下載離線 DB-IP City Lite + ASN Lite；一般直接開啟 NetTrafiq.exe 於視窗內點選下載即可
.\download-geoip.ps1

# 編譯 Release 單一原生執行檔（target\release\NetTrafiq.exe；會自動關閉正在執行的舊版程式以避免鎖檔）
.\build.ps1

# 啟動原生桌面應用程式
.\run.ps1

# 打包單一可攜式執行檔 dist\NetTrafiq.exe 與 ZIP
.\pack.ps1

# 執行單元測試與實機 Win32 原生採集驗證
cargo test -- --nocapture
```

## 環境變數（同時相容舊版 `NETMON_*`）
| 變數 | 說明 |
| :--- | :--- |
| `NETTRAFIQ_PORT` | 覆寫背景本機 REST API 埠號（預設 `8765`，僅綁定 `127.0.0.1`） |
| `NETTRAFIQ_HTTP=1` | 強制啟用背景本機 REST API（預設關閉；亦可於「檢視」選單勾選）。需 Bearer／`X-NetTrafiq-Token`，權杖位於 `%LOCALAPPDATA%\NetTrafiq\api_token.txt` |
| `NETTRAFIQ_NO_HTTP=1` | 強制關閉背景本機 REST API |
| `NETTRAFIQ_ENFORCE=0` | **關閉**與 Windows Defender Firewall 的預設連動（除錯用）。未設定時 Windows 版預設會把 Deny 同步為 `NetTrafiq_*`；管理員啟動會檢查／嘗試開啟系統防火牆 |
| `NETTRAFIQ_SIGN_CERT` | （僅 `pack.ps1`）Authenticode **Code Signing** 憑證指紋或 PFX 路徑（不可用一般 SSL 憑證） |
| `NETTRAFIQ_SIGN_PASSWORD` | （僅 `pack.ps1`）PFX 密碼（若有） |
| `NETTRAFIQ_TIMESTAMP_URL` | （僅 `pack.ps1`）時間戳伺服器（預設 DigiCert） |
| `NETTRAFIQ_GEOIP_DB` | 手動指定本機 City / Country `.mmdb` 檔案路徑 |
| `NETTRAFIQ_GEOIP_ASN_DB` | 手動指定本機 ASN `.mmdb` 檔案路徑 |
| `NETTRAFIQ_ORIGIN` | 手動覆寫本機地圖起點座標（格式：`Taipei,25.033,121.5654`） |

## 外部下載清單與網路透明聲明（What & Where NetTrafiq Downloads）

NetTrafiq 預設為 **100% 純離線模式（零背景對外連線、零遙測上傳、零線上 GeoIP API 查詢、數位簽章驗證嚴格離線）**。以下列出程式內**所有**可能從外部下載的檔案、官方來源網址與本機存放路徑（亦可在程式上方選單「**說明 (H) → 下載來源與資料透明聲明...**」即時檢視已下載檔案大小與更新時間）：

| 類別 | 下載項目與本機檔名 | 官方下載來源 URL（WinHTTP HTTPS） | 本機存放路徑 | 用途與觸發時機 |
| :--- | :--- | :--- | :--- | :--- |
| **離線 GeoIP** | **DB-IP City Lite**（`dbip-city-lite.mmdb`，CC BY 4.0） | `https://download.db-ip.com/free/dbip-city-lite-{YYYY-MM}.mmdb.gz` | `%LOCALAPPDATA%\NetTrafiq\geoip\dbip-city-lite.mmdb` | 離線解析公網 IP 國家／城市／座標；僅於使用者手動下載，或勾選「每月初提醒」後於提醒視窗確認下載 |
| **離線 GeoIP** | **DB-IP ASN Lite**（`dbip-asn-lite.mmdb`，CC BY 4.0） | `https://download.db-ip.com/free/dbip-asn-lite-{YYYY-MM}.mmdb.gz` | `%LOCALAPPDATA%\NetTrafiq\geoip\dbip-asn-lite.mmdb` | 離線解析遠端 IP 電信商（ISP）與 ASN 組織；同上觸發條件 |
| **C2 威脅情資** | **abuse.ch Feodo Tracker**（`feodo-c2.txt`） | `https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt` | `%LOCALAPPDATA%\NetTrafiq\threat_intel\feodo-c2.txt` | 離線比對已知殭屍網路與惡意軟體 C2 伺服器 IP；僅於手動下載，或勾選定期提醒後於提醒視窗確認下載 |
| **C2 威脅情資** | **Spamhaus DROP**（`spamhaus-drop.txt`） | `https://www.spamhaus.org/drop/drop.txt` | `%LOCALAPPDATA%\NetTrafiq\threat_intel\spamhaus-drop.txt` | 離線比對惡意 CIDR 網段；同上觸發條件 |
| **C2 威脅情資** | **Emerging Threats Compromised IPs**（`emerging-compromised.txt`） | `https://rules.emergingthreats.net/blockrules/compromised-ips.txt` | `%LOCALAPPDATA%\NetTrafiq\threat_intel\emerging-compromised.txt` | 離線比對已知遭入侵之惡意主機 IP；同上觸發條件 |

> **註**：下載 GeoIP 時會先以輕量 `HEAD` 確認 `download.db-ip.com` 最新釋出月份（`{YYYY-MM}`），若本機已是最新版則跳過下載。

除上表的手動下載外，只有使用者主動操作時才會再連外：

| 動作 | 來源 | 觸發時機 |
| :--- | :--- | :--- |
| Public IP | `https://api.ipify.org/`，失敗再試 `https://icanhazip.com/` | 點頂部 Public IP 旋轉圖標 |
| 檢查更新 | `https://api.github.com/repos/Symbol1001/NetTrafiq/releases/latest` | 說明選單或關於視窗手動檢查；目前公開最新發行是 Windows `v0.6.6`。可選每 7 天提醒，不自動下載安裝 |

## 資料授權與致謝（Data Attribution）
- **離線 IP 地理定位資料庫**：[IP Geolocation by DB-IP](https://db-ip.com)（DB-IP Lite City / ASN，[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)）；亦相容使用者自行提供之 MaxMind GeoLite2 `.mmdb`。
- **離線 C2 / 惡意 IP 威脅情資清單**：[abuse.ch Feodo Tracker](https://feodotracker.abuse.ch/)、[The Spamhaus Project DROP](https://www.spamhaus.org/drop/)、[Proofpoint Emerging Threats](https://rules.emergingthreats.net/)。
- **世界地圖向量國界資料**：[Natural Earth](https://www.naturalearthdata.com/)（Public Domain）。
