# NetTrafiq Local Desktop API 與 PolicyEngine 規格

Windows 桌面版（`desktop-windows`）本機 API 僅監聽 `127.0.0.1:8765`（可用 `NETTRAFIQ_PORT` / `NETMON_PORT` 覆寫；可用 `NETTRAFIQ_NO_HTTP=1` 關閉）。

## HTTP 端點

| Method & Path | 說明 |
| :--- | :--- |
| `GET /`、`GET /desktop` | Obsidian Telemetry Glass 桌面儀表板 HTML |
| `GET /world-countries.json` | 離線 Natural Earth 110m 全球國界向量 |
| `GET /icon.svg` | 應用程式 SVG 圖示 |
| `GET /api/v1/health` | 健康檢查 |
| `GET /api/v1/hosts` | 本機摘要、政策摘要、波形序列 |
| `GET /api/v1/hosts/<host_id>` | 網卡、作用中連線、TCP 狀態統計 |
| `GET /api/v1/history?period=hourly\|daily\|monthly` | SQLite 歷史流量統計 |
| `GET /api/v1/geo` | 遠端連線地理分佈 |
| `GET /api/v1/policy` | 政策摘要、規則與 EnforceBackend 快照 |
| `GET /api/v1/policy/<id>` | 查詢單一政策規則 |
| `POST /api/v1/policy` | 新增或更新政策規則 |
| `POST /api/v1/policy/remember` | 由連線列一鍵記住規則 |
| `POST /api/v1/policy/evaluate` | 評估政策決策 |
| `DELETE /api/v1/policy/<id>` | 刪除規則並同步 EnforceBackend |

## 政策規則資料模型

```json
{
  "id": "uuid",
  "app_path": "C:\\Program Files\\Example\\app.exe",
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

- 預設 Enforcement 為 **fail-open（record-only）**；`NETTRAFIQ_ENFORCE=1` 或以系統管理員啟用主動防火牆時，同步 `Deny` 規則至 Windows Defender Firewall（前綴 `NetTrafiq_`）。
- `app_path` 比對不分大小寫；可一鍵建立規則、`SetTcpEntry` 中斷 TCP、或終止程序。
- 即時連線「追蹤」切入監看模式單一應用（`watch.db`）。
