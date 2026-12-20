# Changelog

All notable changes to this project are documented in this file.

## [0.6.4] — 2026-12-20

### Windows（`desktop-windows`）

- **表格彈性欄寬**：連線／安全／政策／歷史／介面等資料表改為短欄固定、長文字欄依視窗可用寬度按權重分配；視窗明顯變寬／變窄時重新自動分配（仍可手拖欄寬）。
- **文件對齊現況**：連線列顯示遠端 IP、地理位置與 ISP；政策庫保留 `remote_domain`，畫面尚未把目的地翻成網域名稱。本機 API 預設關閉；啟用後除 `/`、`/desktop`、`/api/v1/health` 外需權杖。Public IP 與 GitHub 更新檢查僅在使用者手動操作或可選提醒時連外，不會靜默下載離線資料庫。

## [0.6.3] — 2026-12-15

### Windows（`desktop-windows`）

- **提升權限重啟**：修正「以系統管理員身分重啟」會連跳兩次 UAC、隨後程式消失；結束時非管理員不再為清防火牆彈 UAC；提權重啟走專用快速退出並加長單實例等待；重啟按鈕防連點。
- **封鎖語意**：即時連線「封鎖程式」改為該執行檔全部外連（RemoteIP=Any）；另提供「封鎖此 IP」；套用 Deny 成功後中斷相符 IPv4 TCP。僅封鎖使用者指定的程式路徑（不自動擴到同產品其他 exe）。
- **Defender 同步**：`program=` 路徑含空白時加引號；Deny 僅在管理員進程寫入 `NetTrafiq_*`。
- **結束後保留規則**：離開 NetTrafiq 不再清除 `NetTrafiq_*`；卸載或關閉連動時才清除，關閉後封鎖仍持續生效。
- **啟動對帳**：比對 Defender `NetTrafiq_*` 數量與本機 Deny 紀錄；不一致時以防火牆規則為準匯入政策庫。
- **非管理員唯讀政策**：一般權限不可封鎖程式／IP、不可新增／編輯／刪除防火牆政策；需至「提升權限」以管理員重啟（不再提供單次 UAC 寫入政策）。
- **安全監看**：新增「信任清單」子分頁（檢視／移除信任 App／IP）；頁首不再放提升權限捷徑。
- **提升權限頁**：整合為單一卡片分段說明；側欄「防火牆政策」徽章改為「新N」或 Deny 規則數，避免與規則數混淆。
- **狀態列**：移除底部引擎行銷文案。

## [0.6.2] — 2026-12-15

### Windows（`desktop-windows`）

- **檢查更新**：說明選單／關於視窗可查 GitHub Releases；有新版時告知並可開啟 Release 頁（不自動下載安裝；預設不連外）。
- **可選到期提醒**：設定可勾選定期提醒檢查更新（預設關閉）。
- **提升權限**（安全與控管）：統一說明需管理員的功能（TCP EStats、防火牆、中斷連線／結束程序），並集中「以系統管理員重啟」與「同步 Deny 到 Defender」；安全監看／防火牆政策改為導向此頁。
- **IPv6 TCP 流量**：非 LISTEN 的 IPv6 TCP 以 `GetPerTcp6ConnectionEStats` 量測（與 IPv4 EStats 對稱）。
- **離線資料庫**：缺檔／到期只跳出提醒視窗，不再靜默下載威脅情資或 GeoIP；安全監看改由左下角 Offline DB 統一入口。
- **頂部列**：`Hostname`／`LAN IP`／`Public IP`（預設 `-`，點 8pt 旋轉圖標才查詢公網 IP，不自動連外）。
- **防火牆政策**：Windows 預設連動 Defender；Deny → `NetTrafiq_*`（應用程式路徑 + 遠端 IP/CIDR）。政策頁只顯示連動／系統防火牆狀態（無「啟用主動封鎖」勾選）；管理員啟動會檢查並嘗試開啟系統防火牆。除錯可設 `NETTRAFIQ_ENFORCE=0`。
- **圖示**：雷達／地球＋流量波形新版；舊雙波形圖示保留於 `assets/legacy`、`icons/legacy`。

## [0.6.1] — 2026-12-15

### Windows（`desktop-windows`）

- **偵測加深**：首次外連、短時間多目標、隧道／異常埠、低信任簽章、父程序鏈（均可在安全頁開關）。
- **半自動反應**：Critical C2「立即封鎖此 IP」、建議封鎖、批次 Track／封鎖／清除；仍需一次點擊，預設不自動寫入 Defender。
- **信任／降噪 allowlist**：信任 App／IP，寫入 `settings.json`。
- **今日安全摘要**與一日報告匯出（UTF-8 BOM CSV + Markdown）。
- **情資新鮮度**：顯示筆數、年齡、SHA-256；超過 7 天黃字提醒（不自動外連）。

## [0.6.0] — 2026-12-15

> **公開 GitHub 工作樹：`C:\Users\matth\dev_github\NetTrafiq`**（[Symbol1001/NetTrafiq](https://github.com/Symbol1001/NetTrafiq)；目前僅同步 Windows 桌面版）。  
> macOS／Linux／Python TUI 為工作檔，不進公開樹。

### Windows（`desktop-windows` → `dev_github\NetTrafiq\desktop-windows`）

- **安全監看**拆成「即時風險」與「監看模式」子頁。
- **即時風險**：累積式 Tracking Log（時間欄、新→舊、可清除）。
- **監看模式**：基線差異（Baseline Diff）與單一應用（App Track）；資料寫入 `watch.db`；可匯出 CSV。
- **即時連線**快速政策／右鍵新增「追蹤」，切入監看模式單一應用。
- IPv4 TCP EStats 每連線／每程序流量、本機 API 預設關閉＋權杖、安裝／卸載腳本與可選 Authenticode 打包流程。
- 授權 **MIT**；文件與架構／API 規格一併對齊。
