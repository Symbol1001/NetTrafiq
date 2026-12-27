//! SQLite hourly/daily/monthly traffic history store for NetTrafiq Windows Desktop.

use chrono::{Duration, Local};
use rusqlite::{params, Connection};
use serde::Serialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

#[derive(Debug, Clone, Serialize)]
pub struct HistoryBucket {
    pub period: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub total_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct AppTrafficSummary {
    pub app_path: String,
    pub process_name: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub total_bytes: u64,
}

pub fn app_data_dir() -> PathBuf {
    let base = if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        if !xdg.trim().is_empty() {
            PathBuf::from(xdg)
        } else {
            dirs::data_local_dir().unwrap_or_else(|| PathBuf::from("."))
        }
    } else {
        dirs::data_local_dir().unwrap_or_else(|| PathBuf::from("."))
    };

    let target = base.join("NetTrafiq");
    let legacy = base.join("netmon-desktop");

    // One-time seamless migration from legacy `netmon-desktop` data folder if present
    if !target.exists() && legacy.exists() {
        if std::fs::create_dir_all(&target).is_ok() {
            for db_name in ["traffic.db", "policy.db", "geoip_cache.db"] {
                let src = legacy.join(db_name);
                let dst = target.join(db_name);
                if src.exists() && !dst.exists() {
                    let _ = std::fs::copy(&src, &dst);
                }
            }
        }
    }
    target
}

/// Hourly interface aggregates retained for 90 days.
pub const HOURLY_RETENTION_DAYS: i64 = 90;
/// Per-application hourly detail retained for 7 days.
pub const APP_HOURLY_RETENTION_DAYS: i64 = 7;

pub struct TrafficStore {
    conn: Mutex<Connection>,
    pending: Mutex<HashMap<(String, String), (u64, u64)>>,
    pending_apps: Mutex<HashMap<(String, String, String), (u64, u64)>>,
}

impl TrafficStore {
    fn init_schema(conn: &Connection) -> rusqlite::Result<()> {
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=NORMAL;
             CREATE TABLE IF NOT EXISTS hourly_traffic (
                 bucket TEXT NOT NULL,
                 interface TEXT NOT NULL,
                 rx_bytes INTEGER NOT NULL DEFAULT 0,
                 tx_bytes INTEGER NOT NULL DEFAULT 0,
                 PRIMARY KEY (bucket, interface)
             );
             CREATE INDEX IF NOT EXISTS idx_hourly_iface_bucket
                 ON hourly_traffic (interface, bucket);
             CREATE TABLE IF NOT EXISTS app_hourly_traffic (
                 bucket TEXT NOT NULL,
                 app_path TEXT NOT NULL,
                 process_name TEXT NOT NULL DEFAULT '',
                 rx_bytes INTEGER NOT NULL DEFAULT 0,
                 tx_bytes INTEGER NOT NULL DEFAULT 0,
                 PRIMARY KEY (bucket, app_path)
             );
             CREATE INDEX IF NOT EXISTS idx_app_hourly_bucket
                 ON app_hourly_traffic (bucket);",
        )?;
        Ok(())
    }

    pub fn open(db_path: Option<PathBuf>) -> rusqlite::Result<Self> {
        let path = db_path.unwrap_or_else(|| app_data_dir().join("traffic.db"));
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let conn = Connection::open(&path)?;
        Self::init_schema(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
            pending: Mutex::new(HashMap::new()),
            pending_apps: Mutex::new(HashMap::new()),
        })
    }

    #[cfg(test)]
    pub fn open_in_memory() -> rusqlite::Result<Self> {
        let conn = Connection::open_in_memory()?;
        Self::init_schema(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
            pending: Mutex::new(HashMap::new()),
            pending_apps: Mutex::new(HashMap::new()),
        })
    }

    pub fn record_deltas(&self, deltas: &[(&str, u64, u64)]) {
        let bucket = Local::now().format("%Y-%m-%d %H:00").to_string();
        let mut guard = self.pending.lock().unwrap();
        for &(iface, rx, tx) in deltas {
            if rx == 0 && tx == 0 {
                continue;
            }
            let entry = guard.entry((bucket.clone(), iface.to_string())).or_insert((0, 0));
            entry.0 = entry.0.saturating_add(rx);
            entry.1 = entry.1.saturating_add(tx);
        }
    }

    /// Record measured per-app byte deltas (from TCP EStats rate * sample interval).
    pub fn record_app_deltas(&self, deltas: &[(&str, &str, u64, u64)]) {
        let bucket = Local::now().format("%Y-%m-%d %H:00").to_string();
        let mut guard = self.pending_apps.lock().unwrap();
        for &(app_path, process_name, rx, tx) in deltas {
            if rx == 0 && tx == 0 {
                continue;
            }
            let key = (
                bucket.clone(),
                app_path.to_string(),
                process_name.to_string(),
            );
            let entry = guard.entry(key).or_insert((0, 0));
            entry.0 = entry.0.saturating_add(rx);
            entry.1 = entry.1.saturating_add(tx);
        }
    }

    pub fn flush(&self) {
        let batch: Vec<((String, String), (u64, u64))> = {
            let mut guard = self.pending.lock().unwrap();
            if guard.is_empty() {
                Vec::new()
            } else {
                guard.drain().collect()
            }
        };
        let app_batch: Vec<((String, String, String), (u64, u64))> = {
            let mut guard = self.pending_apps.lock().unwrap();
            if guard.is_empty() {
                Vec::new()
            } else {
                guard.drain().collect()
            }
        };
        if batch.is_empty() && app_batch.is_empty() {
            return;
        }
        if let Ok(mut conn) = self.conn.lock() {
            if let Ok(tx) = conn.transaction() {
                for ((bucket, iface), (rx, tx_b)) in batch {
                    let _ = tx.execute(
                        "INSERT INTO hourly_traffic (bucket, interface, rx_bytes, tx_bytes)
                         VALUES (?1, ?2, ?3, ?4)
                         ON CONFLICT(bucket, interface) DO UPDATE SET
                             rx_bytes = rx_bytes + excluded.rx_bytes,
                             tx_bytes = tx_bytes + excluded.tx_bytes",
                        params![bucket, iface, rx as i64, tx_b as i64],
                    );
                }
                for ((bucket, app_path, process_name), (rx, tx_b)) in app_batch {
                    let _ = tx.execute(
                        "INSERT INTO app_hourly_traffic (bucket, app_path, process_name, rx_bytes, tx_bytes)
                         VALUES (?1, ?2, ?3, ?4, ?5)
                         ON CONFLICT(bucket, app_path) DO UPDATE SET
                             process_name = excluded.process_name,
                             rx_bytes = rx_bytes + excluded.rx_bytes,
                             tx_bytes = tx_bytes + excluded.tx_bytes",
                        params![bucket, app_path, process_name, rx as i64, tx_b as i64],
                    );
                }
                let _ = tx.commit();
            }
        }
    }

    /// Drop interface hourly rows older than 90 days and app hourly rows older than 7 days.
    pub fn prune_retention(&self) {
        let iface_cut = (Local::now() - Duration::days(HOURLY_RETENTION_DAYS))
            .format("%Y-%m-%d %H:00")
            .to_string();
        let app_cut = (Local::now() - Duration::days(APP_HOURLY_RETENTION_DAYS))
            .format("%Y-%m-%d %H:00")
            .to_string();
        if let Ok(conn) = self.conn.lock() {
            let _ = conn.execute(
                "DELETE FROM hourly_traffic WHERE bucket < ?1",
                params![iface_cut],
            );
            let _ = conn.execute(
                "DELETE FROM app_hourly_traffic WHERE bucket < ?1",
                params![app_cut],
            );
        }
    }

    pub fn get_today_totals(&self) -> (u64, u64) {
        self.flush();
        let today_prefix = Local::now().format("%Y-%m-%d").to_string();
        let like_pat = format!("{today_prefix}%");
        let conn = self.conn.lock().unwrap();
        let res: rusqlite::Result<(i64, i64)> = conn.query_row(
            "SELECT COALESCE(SUM(rx_bytes), 0), COALESCE(SUM(tx_bytes), 0)
             FROM hourly_traffic
             WHERE bucket LIKE ?1
               AND lower(interface) NOT IN ('lo', 'lo0')",
            params![like_pat],
            |row| Ok((row.get(0)?, row.get(1)?)),
        );
        match res {
            Ok((rx, tx)) => (rx.max(0) as u64, tx.max(0) as u64),
            Err(_) => (0, 0),
        }
    }

    pub fn get_history(&self, period: &str) -> Vec<HistoryBucket> {
        self.flush();
        let now = Local::now();
        let (group_expr, since) = match period {
            "hourly" => (
                "bucket",
                (now - Duration::hours(24))
                    .format("%Y-%m-%d %H:00")
                    .to_string(),
            ),
            "monthly" => (
                "substr(bucket, 1, 7)",
                (now - Duration::days(365))
                    .format("%Y-%m-01 00:00")
                    .to_string(),
            ),
            _ => (
                "substr(bucket, 1, 10)",
                (now - Duration::days(30))
                    .format("%Y-%m-%d 00:00")
                    .to_string(),
            ),
        };
        let sql = format!(
            "SELECT {group_expr} AS grp,
                    COALESCE(SUM(rx_bytes), 0),
                    COALESCE(SUM(tx_bytes), 0)
             FROM hourly_traffic
             WHERE bucket >= ?1
               AND lower(interface) NOT IN ('lo', 'lo0')
             GROUP BY grp
             ORDER BY grp ASC"
        );
        let conn = self.conn.lock().unwrap();
        let mut out = Vec::new();
        if let Ok(mut stmt) = conn.prepare(&sql) {
            if let Ok(rows) = stmt.query_map(params![since], |row| {
                let label: String = row.get(0)?;
                let rx = row.get::<_, i64>(1)?.max(0) as u64;
                let tx = row.get::<_, i64>(2)?.max(0) as u64;
                Ok(HistoryBucket {
                    period: label,
                    rx_bytes: rx,
                    tx_bytes: tx,
                    total_bytes: rx + tx,
                })
            }) {
                for r in rows.flatten() {
                    out.push(r);
                }
            }
        }
        out
    }

    /// Per-application traffic ranking from `app_hourly_traffic` (today or last 7 days).
    /// Grouped case-insensitively by `app_path` for Windows path consistency.
    pub fn get_top_apps(&self, today_only: bool, limit: usize) -> Vec<AppTrafficSummary> {
        self.flush();
        let now = Local::now();
        let since = if today_only {
            now.format("%Y-%m-%d 00:00").to_string()
        } else {
            (now - Duration::days(APP_HOURLY_RETENTION_DAYS))
                .format("%Y-%m-%d 00:00")
                .to_string()
        };
        let lim = (limit.max(1) as i64).min(200);
        let conn = self.conn.lock().unwrap();
        let mut out = Vec::new();
        let sql = "SELECT MAX(app_path) AS ap,
                          MAX(process_name) AS pn,
                          COALESCE(SUM(rx_bytes), 0) AS rx,
                          COALESCE(SUM(tx_bytes), 0) AS tx
                   FROM app_hourly_traffic
                   WHERE bucket >= ?1
                   GROUP BY lower(app_path)
                   HAVING (rx + tx) > 0
                   ORDER BY (rx + tx) DESC
                   LIMIT ?2";
        if let Ok(mut stmt) = conn.prepare(sql) {
            if let Ok(rows) = stmt.query_map(params![since, lim], |row| {
                let app_path: String = row.get(0)?;
                let mut process_name: String = row.get(1)?;
                let rx = row.get::<_, i64>(2)?.max(0) as u64;
                let tx = row.get::<_, i64>(3)?.max(0) as u64;
                if process_name.trim().is_empty() {
                    process_name = Path::new(&app_path)
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or(&app_path)
                        .to_string();
                }
                Ok(AppTrafficSummary {
                    app_path,
                    process_name,
                    rx_bytes: rx,
                    tx_bytes: tx,
                    total_bytes: rx.saturating_add(tx),
                })
            }) {
                for r in rows.flatten() {
                    out.push(r);
                }
            }
        }
        out
    }

    #[allow(dead_code)]
    pub fn db_exists(path: &Path) -> bool {
        path.is_file()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_and_queries_today_and_history() {
        let store = TrafficStore::open_in_memory().unwrap();
        store.record_deltas(&[("en1", 1024, 512), ("lo0", 9999, 9999)]);
        let (rx, tx) = store.get_today_totals();
        assert_eq!(rx, 1024);
        assert_eq!(tx, 512);
        let hist = store.get_history("daily");
        assert_eq!(hist.len(), 1);
        assert_eq!(hist[0].total_bytes, 1536);

        store.record_app_deltas(&[
            (r"C:\Program Files\App\chrome.exe", "chrome.exe", 4000, 1000),
            (r"c:\program files\app\chrome.exe", "chrome.exe", 500, 500),
            (r"C:\Windows\System32\curl.exe", "curl.exe", 1200, 300),
        ]);
        let top = store.get_top_apps(true, 10);
        assert_eq!(top.len(), 2);
        assert_eq!(top[0].process_name, "chrome.exe");
        assert_eq!(top[0].total_bytes, 6000);
        assert_eq!(top[1].process_name, "curl.exe");
        assert_eq!(top[1].total_bytes, 1500);
    }
}
