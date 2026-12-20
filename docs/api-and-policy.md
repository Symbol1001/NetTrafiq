# NetTrafiq Local Desktop API 與 PolicyEngine 規格

公開的 Windows 桌面版本機 API **預設關閉**。啟用後僅監聽 `127.0.0.1:8765`（可用 `NETTRAFIQ_PORT` / `NETMON_PORT` 覆寫）。主 UI 是原生 egui，不依賴 HTML 儀表板。

除 `GET /`、`GET /desktop`、`GET /api/v1/health` 外，其餘路徑都需要權杖。權杖可放在：

- `Authorization: Bearer <token>`
- `X-NetTrafiq-Token: <token>`
- 查詢參數 `token`

權杖檔為 `%LOCALAPPDATA%\NetTrafiq\api_token.txt`，僅目前使用者可讀寫。`GET /` 與 `GET /desktop` 回 JSON 端點清單。`GET /world-countries.json` 與 `GET /icon.svg` 在 API 啟用後也需要權杖。

## HTTP 端點

| Method & Path | 說明 |
| :--- | :--- |
| `GET /`、`GET /desktop` | JSON 端點清單（主 UI 不走這條；不需權杖） |
| `GET /world-countries.json` | 離線 Natural Earth 110m 全球 177 國國界向量（需權杖） |
| `GET /icon.svg` | 應用程式 SVG 圖示（需權杖） |
| `GET /api/v1/health` | 健康檢查（`status`, `version`, `platform`, `hosts_total`, `hosts_online`, `uptime_sec`） |
| `GET /api/v1/hosts` | 本機摘要、`desktop_local_mode: true`、`policy` 摘要、`new_app_alerts`、即時波形序列 |
| `GET /api/v1/hosts/<host_id>` | 本機詳細網卡清單、作用中連線（含方向、速率、`process_name` 與 `app_path`）、TCP 狀態統計 |
| `GET /api/v1/history?period=hourly\|daily\|monthly` | SQLite 歷史流量統計（自動排除 loopback） |
| `GET /api/v1/geo` | 遠端連線地理分佈（`origin`、`locations`、`ip_map`、LAN/Tailscale/Loopback 區分） |
| `GET /api/v1/policy` | 政策摘要、規則清單、新程式告警與 EnforceBackend 狀態快照 |
| `GET /api/v1/policy/<id>` | 查詢單一政策規則 |
| `POST /api/v1/policy` | 新增或更新政策規則 |
| `POST /api/v1/policy/remember` | 由連線列一鍵記住規則（`allow` / `deny` / `ask`） |
| `POST /api/v1/policy/evaluate` | 評估指定程式／遠端 IP／方向的政策決策 |
| `DELETE /api/v1/policy/<id>` | 刪除規則並同步 EnforceBackend |

## 政策規則資料模型

```json
{
  "id": "uuid",
  "app_path": "C:\\Program Files\\Example\\example.exe",
  "process_name": "curl",
  "remote_cidr": "1.1.1.1/32",
  "remote_domain": "",
  "direction": "out",
  "action": "allow",
  "ttl_sec": null,
  "created_at": 1700000000.0,
  "expires_at": null,
  "note": "",
  "enabled": true
}
```

- **Windows**：預設連動 Windows Defender Firewall，將啟用中的 `Deny` 規則同步為 `NetTrafiq_*`。僅管理員進程可寫入、修改或刪除政策；非管理員呼叫寫入端點會得到 `403`，需至「提升權限」重啟。中斷 TCP／結束程序在非管理員時仍可能另彈 UAC 幫手。除錯可設 `NETTRAFIQ_ENFORCE=0`（亦相容舊版 `NETMON_ENFORCE`）關閉連動。結束程式後**保留** `NetTrafiq_*`；卸載或關閉連動時才清除。啟動時若 `NetTrafiq_*` 數量與本機 Deny 不一致，以防火牆規則為準匯入政策庫。
- Windows 版的 `app_path` 規則比對採不分大小寫（case-insensitive），並支援由連線列與安全監看分頁一鍵建立規則、中斷 TCP 連線（`SetTcpEntry`）或終止程序；即時連線「快速政策／右鍵」的「追蹤」會切入監看模式單一應用（`watch.db`）。
- `remote_domain` 是保留欄位。目前建立規則時寫入空字串，政策比對與連線畫面都以 IP／CIDR 與程式路徑為準。連線列顯示遠端 IP、地理位置與 ISP。
