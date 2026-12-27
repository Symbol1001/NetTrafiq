//! Watch Mode: baseline diff + single-app tracking with SQLite persistence (`watch.db`).

use crate::api::GeoSnapshot;
use crate::collector::ConnectionInfo;
use crate::geoip::{classify_ip_scope, normalize_ip};
use crate::security::{RiskLevel, SecurityEngine, SignatureStatus};
use crate::storage::app_data_dir;
use chrono::Local;
use rusqlite::{params, Connection};
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use uuid::Uuid;

const TIMELINE_CAP: usize = 2000;
const ENDPOINT_RETENTION_DAYS: i64 = 7;
const SESSION_RETENTION_DAYS: i64 = 90;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchKind {
    BaselineDiff,
    AppTrack,
}

impl WatchKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BaselineDiff => "baseline_diff",
            Self::AppTrack => "app_track",
        }
    }

    fn parse(s: &str) -> Self {
        if s == "app_track" {
            Self::AppTrack
        } else {
            Self::BaselineDiff
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchStatus {
    Running,
    Stopped,
}

impl WatchStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Stopped => "stopped",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchEventKind {
    SessionStarted,
    SessionStopped,
    ProcessSeen,
    PidChanged,
    EndpointFirstSeen,
    PortFirstSeen,
    RiskEscalated,
    ThreatHit,
}

impl WatchEventKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SessionStarted => "session_started",
            Self::SessionStopped => "session_stopped",
            Self::ProcessSeen => "process_seen",
            Self::PidChanged => "pid_changed",
            Self::EndpointFirstSeen => "endpoint_first_seen",
            Self::PortFirstSeen => "port_first_seen",
            Self::RiskEscalated => "risk_escalated",
            Self::ThreatHit => "threat_hit",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::SessionStarted => "開始",
            Self::SessionStopped => "停止",
            Self::ProcessSeen => "程式出現",
            Self::PidChanged => "PID 變更",
            Self::EndpointFirstSeen => "新目標",
            Self::PortFirstSeen => "新埠口",
            Self::RiskEscalated => "風險升高",
            Self::ThreatHit => "威脅命中",
        }
    }
}

#[derive(Debug, Clone)]
pub struct WatchSession {
    pub id: String,
    pub kind: WatchKind,
    pub status: WatchStatus,
    pub title: String,
    pub started_at: f64,
    pub stopped_at: Option<f64>,
    pub baseline_app_count: u32,
    pub baseline_pair_count: u32,
    pub target_app_key: Option<String>,
    pub target_app_path: Option<String>,
    pub target_process_name: Option<String>,
    pub include_private: bool,
    pub note: String,
}

#[derive(Debug, Clone)]
pub struct WatchEndpoint {
    pub id: String,
    pub session_id: String,
    pub app_key: String,
    pub app_path: String,
    pub process_name: String,
    pub pid: Option<u32>,
    pub remote_ip: String,
    pub direction: String,
    pub ports: BTreeSet<u16>,
    pub geo_label: String,
    pub isp: String,
    pub first_seen_at: f64,
    pub last_seen_at: f64,
    pub sample_hits: u64,
    pub peak_risk_level: RiskLevel,
    pub last_risk_level: RiskLevel,
    pub signature: SignatureStatus,
    pub reasons: Vec<String>,
    pub is_new_process: bool,
    pub is_new_endpoint: bool,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub traffic_measured: bool,
}

#[derive(Debug, Clone)]
pub struct WatchEvent {
    pub id: String,
    pub session_id: String,
    pub ts: f64,
    pub kind: WatchEventKind,
    pub app_key: String,
    pub process_name: String,
    pub pid: Option<u32>,
    pub remote_ip: Option<String>,
    pub remote_port: Option<u16>,
    pub direction: Option<String>,
    pub proto: Option<String>,
    pub geo_label: Option<String>,
    pub isp: Option<String>,
    pub risk_level: Option<RiskLevel>,
    pub reason: Option<String>,
}

fn now_epoch() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

pub fn app_key_of(c: &ConnectionInfo) -> String {
    app_key_from(&c.app_path, &c.process_name)
}

pub fn app_key_from(app_path: &str, process_name: &str) -> String {
    let path = app_path.trim();
    if !path.is_empty() {
        path.to_ascii_lowercase()
    } else {
        let name = process_name.trim().to_ascii_lowercase();
        if name.is_empty() || name == "-" {
            String::new()
        } else {
            format!("name:{name}")
        }
    }
}

fn risk_to_i(r: RiskLevel) -> i64 {
    r as i64
}

fn risk_from_i(v: i64) -> RiskLevel {
    match v {
        3 => RiskLevel::Critical,
        2 => RiskLevel::High,
        1 => RiskLevel::Medium,
        _ => RiskLevel::Safe,
    }
}

fn sig_to_i(s: SignatureStatus) -> i64 {
    match s {
        SignatureStatus::Signed => 1,
        SignatureStatus::Unsigned => 2,
        SignatureStatus::Unknown => 0,
    }
}

fn sig_from_i(v: i64) -> SignatureStatus {
    match v {
        1 => SignatureStatus::Signed,
        2 => SignatureStatus::Unsigned,
        _ => SignatureStatus::Unknown,
    }
}

struct WatchStore {
    conn: Mutex<Connection>,
}

impl WatchStore {
    fn open() -> Result<Self, String> {
        let path = app_data_dir().join("watch.db");
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let conn = Connection::open(&path).map_err(|e| e.to_string())?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=NORMAL;
             CREATE TABLE IF NOT EXISTS watch_sessions (
                 id TEXT PRIMARY KEY,
                 kind TEXT NOT NULL,
                 status TEXT NOT NULL,
                 title TEXT NOT NULL DEFAULT '',
                 started_at REAL NOT NULL,
                 stopped_at REAL,
                 baseline_app_count INTEGER NOT NULL DEFAULT 0,
                 baseline_pair_count INTEGER NOT NULL DEFAULT 0,
                 target_app_key TEXT,
                 target_app_path TEXT,
                 target_process_name TEXT,
                 include_private INTEGER NOT NULL DEFAULT 0,
                 note TEXT NOT NULL DEFAULT ''
             );
             CREATE TABLE IF NOT EXISTS watch_baseline_apps (
                 session_id TEXT NOT NULL,
                 app_key TEXT NOT NULL,
                 PRIMARY KEY (session_id, app_key)
             );
             CREATE TABLE IF NOT EXISTS watch_baseline_pairs (
                 session_id TEXT NOT NULL,
                 app_key TEXT NOT NULL,
                 remote_ip TEXT NOT NULL,
                 PRIMARY KEY (session_id, app_key, remote_ip)
             );
             CREATE TABLE IF NOT EXISTS watch_endpoints (
                 id TEXT PRIMARY KEY,
                 session_id TEXT NOT NULL,
                 app_key TEXT NOT NULL,
                 app_path TEXT NOT NULL DEFAULT '',
                 process_name TEXT NOT NULL DEFAULT '',
                 remote_ip TEXT NOT NULL,
                 direction TEXT NOT NULL DEFAULT 'OUT',
                 ports TEXT NOT NULL DEFAULT '',
                 geo_label TEXT NOT NULL DEFAULT '',
                 isp TEXT NOT NULL DEFAULT '',
                 first_seen_at REAL NOT NULL,
                 last_seen_at REAL NOT NULL,
                 sample_hits INTEGER NOT NULL DEFAULT 0,
                 peak_risk_level INTEGER NOT NULL DEFAULT 0,
                 last_risk_level INTEGER NOT NULL DEFAULT 0,
                 signature INTEGER NOT NULL DEFAULT 0,
                 reasons TEXT NOT NULL DEFAULT '[]',
                 is_new_process INTEGER NOT NULL DEFAULT 0,
                 is_new_endpoint INTEGER NOT NULL DEFAULT 1,
                 rx_bytes INTEGER NOT NULL DEFAULT 0,
                 tx_bytes INTEGER NOT NULL DEFAULT 0,
                 traffic_measured INTEGER NOT NULL DEFAULT 0,
                 UNIQUE(session_id, app_key, remote_ip)
             );
             CREATE TABLE IF NOT EXISTS watch_events (
                 id TEXT PRIMARY KEY,
                 session_id TEXT NOT NULL,
                 ts REAL NOT NULL,
                 kind TEXT NOT NULL,
                 app_key TEXT NOT NULL DEFAULT '',
                 process_name TEXT NOT NULL DEFAULT '',
                 pid INTEGER,
                 remote_ip TEXT,
                 remote_port INTEGER,
                 direction TEXT,
                 proto TEXT,
                 geo_label TEXT,
                 isp TEXT,
                 risk_level INTEGER,
                 reason TEXT,
                 detail_json TEXT
             );
             CREATE INDEX IF NOT EXISTS idx_watch_endpoints_session
                 ON watch_endpoints(session_id, last_seen_at DESC);
             CREATE INDEX IF NOT EXISTS idx_watch_events_session_ts
                 ON watch_events(session_id, ts);",
        )
        .map_err(|e| e.to_string())?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn open_memory() -> Result<Self, String> {
        let conn = Connection::open_in_memory().map_err(|e| e.to_string())?;
        // Reuse schema init via temporary path-less batch — duplicate open()'s DDL.
        let store = Self {
            conn: Mutex::new(conn),
        };
        {
            let c = store.conn.lock().map_err(|e| e.to_string())?;
            c.execute_batch(
                "CREATE TABLE IF NOT EXISTS watch_sessions (
                     id TEXT PRIMARY KEY, kind TEXT NOT NULL, status TEXT NOT NULL,
                     title TEXT NOT NULL DEFAULT '', started_at REAL NOT NULL, stopped_at REAL,
                     baseline_app_count INTEGER NOT NULL DEFAULT 0,
                     baseline_pair_count INTEGER NOT NULL DEFAULT 0,
                     target_app_key TEXT, target_app_path TEXT, target_process_name TEXT,
                     include_private INTEGER NOT NULL DEFAULT 0, note TEXT NOT NULL DEFAULT ''
                 );
                 CREATE TABLE IF NOT EXISTS watch_baseline_apps (
                     session_id TEXT NOT NULL, app_key TEXT NOT NULL,
                     PRIMARY KEY (session_id, app_key)
                 );
                 CREATE TABLE IF NOT EXISTS watch_baseline_pairs (
                     session_id TEXT NOT NULL, app_key TEXT NOT NULL, remote_ip TEXT NOT NULL,
                     PRIMARY KEY (session_id, app_key, remote_ip)
                 );
                 CREATE TABLE IF NOT EXISTS watch_endpoints (
                     id TEXT PRIMARY KEY, session_id TEXT NOT NULL, app_key TEXT NOT NULL,
                     app_path TEXT NOT NULL DEFAULT '', process_name TEXT NOT NULL DEFAULT '',
                     remote_ip TEXT NOT NULL, direction TEXT NOT NULL DEFAULT 'OUT',
                     ports TEXT NOT NULL DEFAULT '', geo_label TEXT NOT NULL DEFAULT '',
                     isp TEXT NOT NULL DEFAULT '', first_seen_at REAL NOT NULL,
                     last_seen_at REAL NOT NULL, sample_hits INTEGER NOT NULL DEFAULT 0,
                     peak_risk_level INTEGER NOT NULL DEFAULT 0, last_risk_level INTEGER NOT NULL DEFAULT 0,
                     signature INTEGER NOT NULL DEFAULT 0, reasons TEXT NOT NULL DEFAULT '[]',
                     is_new_process INTEGER NOT NULL DEFAULT 0, is_new_endpoint INTEGER NOT NULL DEFAULT 1,
                     rx_bytes INTEGER NOT NULL DEFAULT 0, tx_bytes INTEGER NOT NULL DEFAULT 0,
                     traffic_measured INTEGER NOT NULL DEFAULT 0,
                     UNIQUE(session_id, app_key, remote_ip)
                 );
                 CREATE TABLE IF NOT EXISTS watch_events (
                     id TEXT PRIMARY KEY, session_id TEXT NOT NULL, ts REAL NOT NULL, kind TEXT NOT NULL,
                     app_key TEXT NOT NULL DEFAULT '', process_name TEXT NOT NULL DEFAULT '',
                     pid INTEGER, remote_ip TEXT, remote_port INTEGER, direction TEXT, proto TEXT,
                     geo_label TEXT, isp TEXT, risk_level INTEGER, reason TEXT, detail_json TEXT
                 );",
            )
            .map_err(|e| e.to_string())?;
        }
        Ok(store)
    }

    fn upsert_session(&self, s: &WatchSession) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|e| e.to_string())?;
        conn.execute(
            "INSERT INTO watch_sessions (
                 id, kind, status, title, started_at, stopped_at,
                 baseline_app_count, baseline_pair_count,
                 target_app_key, target_app_path, target_process_name,
                 include_private, note
             ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)
             ON CONFLICT(id) DO UPDATE SET
                 status=excluded.status,
                 stopped_at=excluded.stopped_at,
                 baseline_app_count=excluded.baseline_app_count,
                 baseline_pair_count=excluded.baseline_pair_count,
                 title=excluded.title,
                 note=excluded.note",
            params![
                s.id,
                s.kind.as_str(),
                s.status.as_str(),
                s.title,
                s.started_at,
                s.stopped_at,
                s.baseline_app_count as i64,
                s.baseline_pair_count as i64,
                s.target_app_key,
                s.target_app_path,
                s.target_process_name,
                s.include_private as i64,
                s.note,
            ],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    fn save_baseline(
        &self,
        session_id: &str,
        apps: &HashSet<String>,
        pairs: &HashSet<(String, String)>,
    ) -> Result<(), String> {
        let mut conn = self.conn.lock().map_err(|e| e.to_string())?;
        let tx = conn.transaction().map_err(|e| e.to_string())?;
        tx.execute(
            "DELETE FROM watch_baseline_apps WHERE session_id=?1",
            params![session_id],
        )
        .map_err(|e| e.to_string())?;
        tx.execute(
            "DELETE FROM watch_baseline_pairs WHERE session_id=?1",
            params![session_id],
        )
        .map_err(|e| e.to_string())?;
        for a in apps {
            tx.execute(
                "INSERT OR IGNORE INTO watch_baseline_apps (session_id, app_key) VALUES (?1,?2)",
                params![session_id, a],
            )
            .map_err(|e| e.to_string())?;
        }
        for (a, ip) in pairs {
            tx.execute(
                "INSERT OR IGNORE INTO watch_baseline_pairs (session_id, app_key, remote_ip) VALUES (?1,?2,?3)",
                params![session_id, a, ip],
            )
            .map_err(|e| e.to_string())?;
        }
        tx.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    fn upsert_endpoint(&self, e: &WatchEndpoint) -> Result<(), String> {
        let ports: String = e
            .ports
            .iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(";");
        let reasons = serde_json::to_string(&e.reasons).unwrap_or_else(|_| "[]".into());
        let conn = self.conn.lock().map_err(|e| e.to_string())?;
        conn.execute(
            "INSERT INTO watch_endpoints (
                 id, session_id, app_key, app_path, process_name, remote_ip, direction, ports,
                 geo_label, isp, first_seen_at, last_seen_at, sample_hits,
                 peak_risk_level, last_risk_level, signature, reasons,
                 is_new_process, is_new_endpoint, rx_bytes, tx_bytes, traffic_measured
             ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22)
             ON CONFLICT(session_id, app_key, remote_ip) DO UPDATE SET
                 process_name=excluded.process_name,
                 app_path=excluded.app_path,
                 direction=excluded.direction,
                 ports=excluded.ports,
                 geo_label=excluded.geo_label,
                 isp=excluded.isp,
                 last_seen_at=excluded.last_seen_at,
                 sample_hits=excluded.sample_hits,
                 peak_risk_level=excluded.peak_risk_level,
                 last_risk_level=excluded.last_risk_level,
                 signature=excluded.signature,
                 reasons=excluded.reasons,
                 rx_bytes=excluded.rx_bytes,
                 tx_bytes=excluded.tx_bytes,
                 traffic_measured=excluded.traffic_measured",
            params![
                e.id,
                e.session_id,
                e.app_key,
                e.app_path,
                e.process_name,
                e.remote_ip,
                e.direction,
                ports,
                e.geo_label,
                e.isp,
                e.first_seen_at,
                e.last_seen_at,
                e.sample_hits as i64,
                risk_to_i(e.peak_risk_level),
                risk_to_i(e.last_risk_level),
                sig_to_i(e.signature),
                reasons,
                e.is_new_process as i64,
                e.is_new_endpoint as i64,
                e.rx_bytes as i64,
                e.tx_bytes as i64,
                e.traffic_measured as i64,
            ],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    fn insert_event(&self, ev: &WatchEvent) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|e| e.to_string())?;
        conn.execute(
            "INSERT INTO watch_events (
                 id, session_id, ts, kind, app_key, process_name, pid,
                 remote_ip, remote_port, direction, proto, geo_label, isp, risk_level, reason, detail_json
             ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,NULL)",
            params![
                ev.id,
                ev.session_id,
                ev.ts,
                ev.kind.as_str(),
                ev.app_key,
                ev.process_name,
                ev.pid.map(|p| p as i64),
                ev.remote_ip,
                ev.remote_port.map(|p| p as i64),
                ev.direction,
                ev.proto,
                ev.geo_label,
                ev.isp,
                ev.risk_level.map(risk_to_i),
                ev.reason,
            ],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    fn mark_stale_running_stopped(&self) {
        if let Ok(conn) = self.conn.lock() {
            let now = now_epoch();
            let _ = conn.execute(
                "UPDATE watch_sessions SET status='stopped', stopped_at=?1
                 WHERE status='running'",
                params![now],
            );
        }
    }

    fn prune(&self) {
        let now = Local::now();
        let ep_cut = (now - chrono::Duration::days(ENDPOINT_RETENTION_DAYS))
            .timestamp() as f64;
        let sess_cut = (now - chrono::Duration::days(SESSION_RETENTION_DAYS))
            .timestamp() as f64;
        if let Ok(conn) = self.conn.lock() {
            let _ = conn.execute(
                "DELETE FROM watch_events WHERE ts < ?1",
                params![ep_cut],
            );
            let _ = conn.execute(
                "DELETE FROM watch_endpoints WHERE last_seen_at < ?1",
                params![ep_cut],
            );
            let _ = conn.execute(
                "DELETE FROM watch_sessions WHERE started_at < ?1 AND status='stopped'",
                params![sess_cut],
            );
        }
    }

    fn list_recent_sessions(&self, limit: usize) -> Vec<WatchSession> {
        let Ok(conn) = self.conn.lock() else {
            return Vec::new();
        };
        let Ok(mut stmt) = conn.prepare(
            "SELECT id, kind, status, title, started_at, stopped_at,
                    baseline_app_count, baseline_pair_count,
                    target_app_key, target_app_path, target_process_name,
                    include_private, note
             FROM watch_sessions
             ORDER BY started_at DESC
             LIMIT ?1",
        ) else {
            return Vec::new();
        };
        let rows = stmt.query_map(params![limit as i64], |row| {
            Ok(WatchSession {
                id: row.get(0)?,
                kind: WatchKind::parse(&row.get::<_, String>(1)?),
                status: if row.get::<_, String>(2)? == "running" {
                    WatchStatus::Running
                } else {
                    WatchStatus::Stopped
                },
                title: row.get(3)?,
                started_at: row.get(4)?,
                stopped_at: row.get(5)?,
                baseline_app_count: row.get::<_, i64>(6)?.max(0) as u32,
                baseline_pair_count: row.get::<_, i64>(7)?.max(0) as u32,
                target_app_key: row.get(8)?,
                target_app_path: row.get(9)?,
                target_process_name: row.get(10)?,
                include_private: row.get::<_, i64>(11)? != 0,
                note: row.get(12)?,
            })
        });
        match rows {
            Ok(iter) => iter.flatten().collect(),
            Err(_) => Vec::new(),
        }
    }

    fn load_endpoints(&self, session_id: &str) -> Vec<WatchEndpoint> {
        let Ok(conn) = self.conn.lock() else {
            return Vec::new();
        };
        let Ok(mut stmt) = conn.prepare(
            "SELECT id, session_id, app_key, app_path, process_name, remote_ip, direction, ports,
                    geo_label, isp, first_seen_at, last_seen_at, sample_hits,
                    peak_risk_level, last_risk_level, signature, reasons,
                    is_new_process, is_new_endpoint, rx_bytes, tx_bytes, traffic_measured
             FROM watch_endpoints WHERE session_id=?1
             ORDER BY last_seen_at DESC",
        ) else {
            return Vec::new();
        };
        let rows = stmt.query_map(params![session_id], |row| {
            let ports_s: String = row.get(7)?;
            let mut ports = BTreeSet::new();
            for p in ports_s.split(';').filter(|s| !s.is_empty()) {
                if let Ok(v) = p.parse::<u16>() {
                    ports.insert(v);
                }
            }
            let reasons_s: String = row.get(16)?;
            let reasons: Vec<String> =
                serde_json::from_str(&reasons_s).unwrap_or_default();
            Ok(WatchEndpoint {
                id: row.get(0)?,
                session_id: row.get(1)?,
                app_key: row.get(2)?,
                app_path: row.get(3)?,
                process_name: row.get(4)?,
                pid: None,
                remote_ip: row.get(5)?,
                direction: row.get(6)?,
                ports,
                geo_label: row.get(8)?,
                isp: row.get(9)?,
                first_seen_at: row.get(10)?,
                last_seen_at: row.get(11)?,
                sample_hits: row.get::<_, i64>(12)?.max(0) as u64,
                peak_risk_level: risk_from_i(row.get(13)?),
                last_risk_level: risk_from_i(row.get(14)?),
                signature: sig_from_i(row.get(15)?),
                reasons,
                is_new_process: row.get::<_, i64>(17)? != 0,
                is_new_endpoint: row.get::<_, i64>(18)? != 0,
                rx_bytes: row.get::<_, i64>(19)?.max(0) as u64,
                tx_bytes: row.get::<_, i64>(20)?.max(0) as u64,
                traffic_measured: row.get::<_, i64>(21)? != 0,
            })
        });
        match rows {
            Ok(iter) => iter.flatten().collect(),
            Err(_) => Vec::new(),
        }
    }

    fn load_events(&self, session_id: &str, limit: usize) -> Vec<WatchEvent> {
        let Ok(conn) = self.conn.lock() else {
            return Vec::new();
        };
        let Ok(mut stmt) = conn.prepare(
            "SELECT id, session_id, ts, kind, app_key, process_name, pid,
                    remote_ip, remote_port, direction, proto, geo_label, isp, risk_level, reason
             FROM watch_events WHERE session_id=?1
             ORDER BY ts DESC LIMIT ?2",
        ) else {
            return Vec::new();
        };
        let rows = stmt.query_map(params![session_id, limit as i64], |row| {
            let kind_s: String = row.get(3)?;
            let kind = match kind_s.as_str() {
                "session_stopped" => WatchEventKind::SessionStopped,
                "process_seen" => WatchEventKind::ProcessSeen,
                "pid_changed" => WatchEventKind::PidChanged,
                "endpoint_first_seen" => WatchEventKind::EndpointFirstSeen,
                "port_first_seen" => WatchEventKind::PortFirstSeen,
                "risk_escalated" => WatchEventKind::RiskEscalated,
                "threat_hit" => WatchEventKind::ThreatHit,
                _ => WatchEventKind::SessionStarted,
            };
            Ok(WatchEvent {
                id: row.get(0)?,
                session_id: row.get(1)?,
                ts: row.get(2)?,
                kind,
                app_key: row.get(4)?,
                process_name: row.get(5)?,
                pid: row
                    .get::<_, Option<i64>>(6)?
                    .map(|v| v.max(0) as u32),
                remote_ip: row.get(7)?,
                remote_port: row
                    .get::<_, Option<i64>>(8)?
                    .map(|v| v.clamp(0, 65535) as u16),
                direction: row.get(9)?,
                proto: row.get(10)?,
                geo_label: row.get(11)?,
                isp: row.get(12)?,
                risk_level: row.get::<_, Option<i64>>(13)?.map(risk_from_i),
                reason: row.get(14)?,
            })
        });
        match rows {
            Ok(iter) => iter.flatten().collect(),
            Err(_) => Vec::new(),
        }
    }
}

/// In-memory + SQLite-backed watch runtime (at most one running session).
pub struct WatchRuntime {
    store: WatchStore,
    pub session: Option<WatchSession>,
    baseline_apps: HashSet<String>,
    baseline_pairs: HashSet<(String, String)>,
    endpoints: HashMap<(String, String), WatchEndpoint>,
    timeline: VecDeque<WatchEvent>,
    seen_process_keys: HashSet<String>,
    last_pid_by_app: HashMap<String, u32>,
    last_sample_seq: u64,
    started_instant: Option<Instant>,
    /// Dedup keys for first-seen style events: kind|app|ip|port
    emitted_keys: HashSet<String>,
}

impl WatchRuntime {
    pub fn start() -> Self {
        let store = match WatchStore::open() {
            Ok(s) => s,
            Err(e) => {
                eprintln!("[nettrafiq] watch.db unavailable ({e}); using in-memory store");
                WatchStore::open_memory().expect("in-memory watch store")
            }
        };
        store.mark_stale_running_stopped();
        store.prune();
        Self {
            store,
            session: None,
            baseline_apps: HashSet::new(),
            baseline_pairs: HashSet::new(),
            endpoints: HashMap::new(),
            timeline: VecDeque::with_capacity(TIMELINE_CAP),
            seen_process_keys: HashSet::new(),
            last_pid_by_app: HashMap::new(),
            last_sample_seq: 0,
            started_instant: None,
            emitted_keys: HashSet::new(),
        }
    }

    pub fn is_active(&self) -> bool {
        self.session
            .as_ref()
            .is_some_and(|s| s.status == WatchStatus::Running)
    }

    pub fn elapsed_secs(&self) -> f64 {
        self.started_instant
            .map(|t| t.elapsed().as_secs_f64())
            .unwrap_or(0.0)
    }

    pub fn baseline_counts(&self) -> (usize, usize) {
        (self.baseline_apps.len(), self.baseline_pairs.len())
    }

    pub fn endpoint_count(&self) -> usize {
        self.endpoints.len()
    }

    pub fn sorted_endpoints(&self) -> Vec<&WatchEndpoint> {
        let mut list: Vec<&WatchEndpoint> = self.endpoints.values().collect();
        list.sort_by(|a, b| {
            b.peak_risk_level
                .cmp(&a.peak_risk_level)
                .then_with(|| b.is_new_process.cmp(&a.is_new_process))
                .then_with(|| b.sample_hits.cmp(&a.sample_hits))
                .then_with(|| a.process_name.cmp(&b.process_name))
        });
        list
    }

    pub fn timeline_newest_first(&self) -> Vec<&WatchEvent> {
        self.timeline.iter().rev().collect()
    }

    pub fn recent_sessions(&self) -> Vec<WatchSession> {
        self.store.list_recent_sessions(20)
    }

    fn push_event(&mut self, mut ev: WatchEvent) {
        if let Some(ref s) = self.session {
            ev.session_id = s.id.clone();
        }
        let _ = self.store.insert_event(&ev);
        if self.timeline.len() >= TIMELINE_CAP {
            self.timeline.pop_front();
        }
        self.timeline.push_back(ev);
    }

    fn emit_once(&mut self, dedup_key: String, ev: WatchEvent) {
        if self.emitted_keys.insert(dedup_key) {
            self.push_event(ev);
        }
    }

    pub fn start_baseline(
        &mut self,
        current_conns: &[ConnectionInfo],
        sample_seq: u64,
        include_private: bool,
    ) {
        self.stop_internal(false);
        self.clear_live();

        let mut apps = HashSet::new();
        let mut pairs = HashSet::new();
        for c in current_conns {
            let ak = app_key_of(c);
            if ak.is_empty() {
                continue;
            }
            apps.insert(ak.clone());
            let rip = normalize_ip(&c.remote_addr);
            if !rip.is_empty() {
                pairs.insert((ak, rip));
            }
        }

        let id = Uuid::new_v4().simple().to_string();
        let session = WatchSession {
            id: id.clone(),
            kind: WatchKind::BaselineDiff,
            status: WatchStatus::Running,
            title: "Baseline Diff".into(),
            started_at: now_epoch(),
            stopped_at: None,
            baseline_app_count: apps.len() as u32,
            baseline_pair_count: pairs.len() as u32,
            target_app_key: None,
            target_app_path: None,
            target_process_name: None,
            include_private,
            note: String::new(),
        };
        let _ = self.store.upsert_session(&session);
        let _ = self.store.save_baseline(&id, &apps, &pairs);

        self.baseline_apps = apps;
        self.baseline_pairs = pairs;
        self.session = Some(session);
        // Allow the current sample to be ingested immediately after start.
        self.last_sample_seq = sample_seq.wrapping_sub(1);
        self.started_instant = Some(Instant::now());

        self.push_event(WatchEvent {
            id: Uuid::new_v4().simple().to_string(),
            session_id: id,
            ts: now_epoch(),
            kind: WatchEventKind::SessionStarted,
            app_key: String::new(),
            process_name: String::new(),
            pid: None,
            remote_ip: None,
            remote_port: None,
            direction: None,
            proto: None,
            geo_label: None,
            isp: None,
            risk_level: None,
            reason: Some("baseline_diff".into()),
        });
    }

    pub fn start_app_track(
        &mut self,
        app_path: &str,
        process_name: &str,
        sample_seq: u64,
        include_private: bool,
    ) -> Result<(), String> {
        let key = app_key_from(app_path, process_name);
        if key.is_empty() {
            return Err("無法決定要追蹤的程式身分（缺少路徑與程序名稱）".into());
        }
        self.stop_internal(false);
        self.clear_live();

        let id = Uuid::new_v4().simple().to_string();
        let title = if !process_name.trim().is_empty() {
            process_name.trim().to_string()
        } else {
            key.clone()
        };
        let session = WatchSession {
            id: id.clone(),
            kind: WatchKind::AppTrack,
            status: WatchStatus::Running,
            title: format!("Track: {title}"),
            started_at: now_epoch(),
            stopped_at: None,
            baseline_app_count: 0,
            baseline_pair_count: 0,
            target_app_key: Some(key.clone()),
            target_app_path: if app_path.trim().is_empty() {
                None
            } else {
                Some(app_path.trim().to_string())
            },
            target_process_name: if process_name.trim().is_empty() {
                None
            } else {
                Some(process_name.trim().to_string())
            },
            // App track defaults to including LAN so single-app history is not empty
            // for local-heavy processes; loopback is still skipped in ingest.
            include_private,
            note: String::new(),
        };
        let _ = self.store.upsert_session(&session);
        self.session = Some(session);
        // Allow the current sample to be ingested immediately after start.
        self.last_sample_seq = sample_seq.wrapping_sub(1);
        self.started_instant = Some(Instant::now());

        self.push_event(WatchEvent {
            id: Uuid::new_v4().simple().to_string(),
            session_id: id,
            ts: now_epoch(),
            kind: WatchEventKind::SessionStarted,
            app_key: key,
            process_name: process_name.trim().to_string(),
            pid: None,
            remote_ip: None,
            remote_port: None,
            direction: None,
            proto: None,
            geo_label: None,
            isp: None,
            risk_level: None,
            reason: Some("app_track".into()),
        });
        Ok(())
    }

    pub fn stop(&mut self) {
        self.stop_internal(true);
    }

    fn stop_internal(&mut self, emit: bool) {
        let stop_ev = if let Some(ref mut s) = self.session {
            if s.status == WatchStatus::Running {
                s.status = WatchStatus::Stopped;
                s.stopped_at = Some(now_epoch());
                let _ = self.store.upsert_session(s);
                for e in self.endpoints.values() {
                    let _ = self.store.upsert_endpoint(e);
                }
                if emit {
                    Some(WatchEvent {
                        id: Uuid::new_v4().simple().to_string(),
                        session_id: s.id.clone(),
                        ts: now_epoch(),
                        kind: WatchEventKind::SessionStopped,
                        app_key: s.target_app_key.clone().unwrap_or_default(),
                        process_name: s.target_process_name.clone().unwrap_or_default(),
                        pid: None,
                        remote_ip: None,
                        remote_port: None,
                        direction: None,
                        proto: None,
                        geo_label: None,
                        isp: None,
                        risk_level: None,
                        reason: None,
                    })
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };
        if let Some(ev) = stop_ev {
            self.push_event(ev);
        }
        self.started_instant = None;
    }

    pub fn clear_live(&mut self) {
        self.session = None;
        self.baseline_apps.clear();
        self.baseline_pairs.clear();
        self.endpoints.clear();
        self.timeline.clear();
        self.seen_process_keys.clear();
        self.last_pid_by_app.clear();
        self.emitted_keys.clear();
        self.last_sample_seq = 0;
        self.started_instant = None;
    }

    pub fn load_session_history(&mut self, session_id: &str) {
        self.stop_internal(false);
        let sessions = self.store.list_recent_sessions(50);
        let Some(sess) = sessions.into_iter().find(|s| s.id == session_id) else {
            return;
        };
        let endpoints = self.store.load_endpoints(session_id);
        let events = self.store.load_events(session_id, TIMELINE_CAP);
        self.clear_live();
        self.session = Some(sess);
        self.endpoints = endpoints
            .into_iter()
            .map(|e| ((e.app_key.clone(), e.remote_ip.clone()), e))
            .collect();
        self.timeline = events.into_iter().rev().collect();
    }

    pub fn ingest(
        &mut self,
        sample_seq: u64,
        conns: &[ConnectionInfo],
        geo: &GeoSnapshot,
        security: &Arc<SecurityEngine>,
    ) {
        if !self.is_active() || sample_seq == self.last_sample_seq {
            return;
        }
        self.last_sample_seq = sample_seq;
        let now = now_epoch();
        let kind = self.session.as_ref().map(|s| s.kind);
        let target = self
            .session
            .as_ref()
            .and_then(|s| s.target_app_key.clone());
        let include_private = self
            .session
            .as_ref()
            .map(|s| s.include_private)
            .unwrap_or(false);
        let session_id = self
            .session
            .as_ref()
            .map(|s| s.id.clone())
            .unwrap_or_default();
        let write_full_timeline = matches!(kind, Some(WatchKind::AppTrack));

        for c in conns {
            if c.direction != "OUT" && c.direction != "IN" {
                continue;
            }
            let ak = app_key_of(c);
            if ak.is_empty() {
                continue;
            }

            if let Some(ref t) = target {
                if &ak != t {
                    continue;
                }
            }

            let rip = normalize_ip(&c.remote_addr);
            if rip.is_empty() {
                continue;
            }
            let scope = classify_ip_scope(&rip);
            if scope == "loopback" {
                continue;
            }
            if !include_private && scope != "public" {
                continue;
            }

            let is_new_proc;
            let is_new_endpoint;
            match kind {
                Some(WatchKind::BaselineDiff) => {
                    let pair = (ak.clone(), rip.clone());
                    if self.baseline_pairs.contains(&pair) {
                        continue;
                    }
                    is_new_proc = !self.baseline_apps.contains(&ak);
                    is_new_endpoint = true;
                }
                Some(WatchKind::AppTrack) => {
                    is_new_proc = false;
                    is_new_endpoint = !self.endpoints.contains_key(&(ak.clone(), rip.clone()));
                }
                None => continue,
            }

            // Process / PID timeline (app_track full; baseline lighter)
            if write_full_timeline || is_new_proc {
                if self.seen_process_keys.insert(ak.clone()) {
                    self.emit_once(
                        format!("process_seen|{ak}"),
                        WatchEvent {
                            id: Uuid::new_v4().simple().to_string(),
                            session_id: session_id.clone(),
                            ts: now,
                            kind: WatchEventKind::ProcessSeen,
                            app_key: ak.clone(),
                            process_name: c.process_name.clone(),
                            pid: c.pid,
                            remote_ip: None,
                            remote_port: None,
                            direction: None,
                            proto: Some(c.proto.clone()),
                            geo_label: None,
                            isp: None,
                            risk_level: None,
                            reason: None,
                        },
                    );
                }
                if let Some(pid) = c.pid {
                    match self.last_pid_by_app.get(&ak).copied() {
                        Some(old) if old != pid => {
                            self.last_pid_by_app.insert(ak.clone(), pid);
                            if write_full_timeline {
                                self.push_event(WatchEvent {
                                    id: Uuid::new_v4().simple().to_string(),
                                    session_id: session_id.clone(),
                                    ts: now,
                                    kind: WatchEventKind::PidChanged,
                                    app_key: ak.clone(),
                                    process_name: c.process_name.clone(),
                                    pid: Some(pid),
                                    remote_ip: None,
                                    remote_port: None,
                                    direction: None,
                                    proto: None,
                                    geo_label: None,
                                    isp: None,
                                    risk_level: None,
                                    reason: Some(format!("pid {old} → {pid}")),
                                });
                            }
                        }
                        None => {
                            self.last_pid_by_app.insert(ak.clone(), pid);
                        }
                        _ => {}
                    }
                }
            }

            let risk = security.assess_connection(c);
            let geo_info = geo.ip_map.get(&rip);
            let geo_label = geo_info
                .map(|g| g.label.clone())
                .unwrap_or_else(|| "-".into());
            let isp = geo_info
                .map(|g| {
                    if g.isp.is_empty() {
                        "-".into()
                    } else {
                        g.isp.clone()
                    }
                })
                .unwrap_or_else(|| "-".into());

            let key = (ak.clone(), rip.clone());
            let is_first_endpoint = !self.endpoints.contains_key(&key);

            let (port_is_new, escalated, flush_ep) = {
                let entry = self.endpoints.entry(key).or_insert_with(|| WatchEndpoint {
                    id: Uuid::new_v4().simple().to_string(),
                    session_id: session_id.clone(),
                    app_key: ak.clone(),
                    app_path: c.app_path.clone(),
                    process_name: c.process_name.clone(),
                    pid: c.pid,
                    remote_ip: rip.clone(),
                    direction: c.direction.clone(),
                    ports: BTreeSet::new(),
                    geo_label: geo_label.clone(),
                    isp: isp.clone(),
                    first_seen_at: now,
                    last_seen_at: now,
                    sample_hits: 0,
                    peak_risk_level: risk.level,
                    last_risk_level: risk.level,
                    signature: risk.signature,
                    reasons: risk.reasons.clone(),
                    is_new_process: is_new_proc,
                    is_new_endpoint,
                    rx_bytes: 0,
                    tx_bytes: 0,
                    traffic_measured: false,
                });

                let port_is_new = c
                    .remote_port
                    .map(|p| !entry.ports.contains(&p))
                    .unwrap_or(false);
                if let Some(p) = c.remote_port {
                    entry.ports.insert(p);
                }
                entry.pid = c.pid.or(entry.pid);
                entry.last_seen_at = now;
                entry.sample_hits = entry.sample_hits.saturating_add(1);
                entry.direction = c.direction.clone();
                if c.traffic_measured {
                    entry.traffic_measured = true;
                    entry.rx_bytes = entry.rx_bytes.max(c.rx_bytes);
                    entry.tx_bytes = entry.tx_bytes.max(c.tx_bytes);
                }

                let escalated = risk.level > entry.peak_risk_level;
                if escalated {
                    entry.peak_risk_level = risk.level;
                }
                entry.last_risk_level = risk.level;
                if !risk.reasons.is_empty() {
                    entry.reasons = risk.reasons.clone();
                }
                if entry.signature == SignatureStatus::Unknown
                    && risk.signature != SignatureStatus::Unknown
                {
                    entry.signature = risk.signature;
                }
                if geo_label != "-" {
                    entry.geo_label = geo_label.clone();
                }
                if isp != "-" {
                    entry.isp = isp.clone();
                }

                let flush = if entry.sample_hits == 1 || entry.sample_hits % 5 == 0 {
                    Some(entry.clone())
                } else {
                    None
                };
                (port_is_new, escalated, flush)
            };

            if is_first_endpoint {
                self.emit_once(
                    format!("endpoint_first|{ak}|{rip}"),
                    WatchEvent {
                        id: Uuid::new_v4().simple().to_string(),
                        session_id: session_id.clone(),
                        ts: now,
                        kind: WatchEventKind::EndpointFirstSeen,
                        app_key: ak.clone(),
                        process_name: c.process_name.clone(),
                        pid: c.pid,
                        remote_ip: Some(rip.clone()),
                        remote_port: c.remote_port,
                        direction: Some(c.direction.clone()),
                        proto: Some(c.proto.clone()),
                        geo_label: Some(geo_label.clone()),
                        isp: Some(isp.clone()),
                        risk_level: Some(risk.level),
                        reason: risk.reasons.first().cloned(),
                    },
                );
            }

            if write_full_timeline && port_is_new {
                if let Some(p) = c.remote_port {
                    self.emit_once(
                        format!("port_first|{ak}|{rip}|{p}"),
                        WatchEvent {
                            id: Uuid::new_v4().simple().to_string(),
                            session_id: session_id.clone(),
                            ts: now,
                            kind: WatchEventKind::PortFirstSeen,
                            app_key: ak.clone(),
                            process_name: c.process_name.clone(),
                            pid: c.pid,
                            remote_ip: Some(rip.clone()),
                            remote_port: Some(p),
                            direction: Some(c.direction.clone()),
                            proto: Some(c.proto.clone()),
                            geo_label: Some(geo_label.clone()),
                            isp: Some(isp.clone()),
                            risk_level: Some(risk.level),
                            reason: None,
                        },
                    );
                }
            }

            if escalated {
                self.push_event(WatchEvent {
                    id: Uuid::new_v4().simple().to_string(),
                    session_id: session_id.clone(),
                    ts: now,
                    kind: WatchEventKind::RiskEscalated,
                    app_key: ak.clone(),
                    process_name: c.process_name.clone(),
                    pid: c.pid,
                    remote_ip: Some(rip.clone()),
                    remote_port: c.remote_port,
                    direction: Some(c.direction.clone()),
                    proto: Some(c.proto.clone()),
                    geo_label: Some(geo_label.clone()),
                    isp: Some(isp.clone()),
                    risk_level: Some(risk.level),
                    reason: risk.reasons.first().cloned(),
                });
            }

            if risk.threat_feed.is_some() {
                self.emit_once(
                    format!("threat|{ak}|{rip}"),
                    WatchEvent {
                        id: Uuid::new_v4().simple().to_string(),
                        session_id: session_id.clone(),
                        ts: now,
                        kind: WatchEventKind::ThreatHit,
                        app_key: ak.clone(),
                        process_name: c.process_name.clone(),
                        pid: c.pid,
                        remote_ip: Some(rip.clone()),
                        remote_port: c.remote_port,
                        direction: Some(c.direction.clone()),
                        proto: Some(c.proto.clone()),
                        geo_label: Some(geo_label),
                        isp: Some(isp),
                        risk_level: Some(risk.level),
                        reason: risk.threat_feed.clone(),
                    },
                );
            }

            if let Some(ep) = flush_ep {
                let _ = self.store.upsert_endpoint(&ep);
            }
        }
    }

    pub fn export_endpoints_csv(&self) -> Result<PathBuf, String> {
        let export_dir = app_data_dir().join("exports");
        std::fs::create_dir_all(&export_dir).map_err(|e| e.to_string())?;
        let kind = self
            .session
            .as_ref()
            .map(|s| s.kind.as_str())
            .unwrap_or("watch");
        let filename = format!(
            "nettrafiq-watch-{}-{}.csv",
            kind,
            Local::now().format("%Y%m%d-%H%M%S")
        );
        let path = export_dir.join(filename);
        let mut out = String::from(
            "\u{feff}風險等級,新程式,程式名稱,數位簽章,方向,遠端IP,埠口,地理位置,ISP,接觸次數,首次出現,最後出現,風險原因,執行檔路徑\r\n",
        );
        for ev in self.sorted_endpoints() {
            let ports: String = ev
                .ports
                .iter()
                .map(|p| p.to_string())
                .collect::<Vec<_>>()
                .join(";");
            let reasons = ev.reasons.join(" | ");
            let new_str = if ev.is_new_process {
                "新增程式"
            } else if ev.is_new_endpoint {
                "新連線目標"
            } else {
                "追蹤中"
            };
            let first = format_ts(ev.first_seen_at);
            let last = format_ts(ev.last_seen_at);
            let hits = ev.sample_hits.to_string();
            let cols = [
                ev.peak_risk_level.label(),
                new_str,
                ev.process_name.as_str(),
                ev.signature.label(),
                ev.direction.as_str(),
                ev.remote_ip.as_str(),
                ports.as_str(),
                ev.geo_label.as_str(),
                ev.isp.as_str(),
                hits.as_str(),
                first.as_str(),
                last.as_str(),
                reasons.as_str(),
                ev.app_path.as_str(),
            ];
            append_csv_row(&mut out, &cols);
        }
        std::fs::write(&path, out.as_bytes()).map_err(|e| e.to_string())?;
        Ok(path)
    }

    pub fn export_timeline_csv(&self) -> Result<PathBuf, String> {
        let export_dir = app_data_dir().join("exports");
        std::fs::create_dir_all(&export_dir).map_err(|e| e.to_string())?;
        let filename = format!(
            "nettrafiq-watch-timeline-{}.csv",
            Local::now().format("%Y%m%d-%H%M%S")
        );
        let path = export_dir.join(filename);
        let mut out = String::from(
            "\u{feff}時間,事件,程式名稱,PID,遠端IP,埠口,方向,協定,地理位置,ISP,風險,說明,執行檔鍵\r\n",
        );
        for ev in self.timeline.iter() {
            let ts = format_ts(ev.ts);
            let pid = ev
                .pid
                .map(|p| p.to_string())
                .unwrap_or_default();
            let port = ev
                .remote_port
                .map(|p| p.to_string())
                .unwrap_or_default();
            let risk = ev
                .risk_level
                .map(|r| r.label())
                .unwrap_or("");
            let cols = [
                ts.as_str(),
                ev.kind.label(),
                ev.process_name.as_str(),
                pid.as_str(),
                ev.remote_ip.as_deref().unwrap_or(""),
                port.as_str(),
                ev.direction.as_deref().unwrap_or(""),
                ev.proto.as_deref().unwrap_or(""),
                ev.geo_label.as_deref().unwrap_or(""),
                ev.isp.as_deref().unwrap_or(""),
                risk,
                ev.reason.as_deref().unwrap_or(""),
                ev.app_key.as_str(),
            ];
            append_csv_row(&mut out, &cols);
        }
        std::fs::write(&path, out.as_bytes()).map_err(|e| e.to_string())?;
        Ok(path)
    }
}

fn format_ts(epoch: f64) -> String {
    if epoch <= 0.0 {
        return String::new();
    }
    chrono::DateTime::from_timestamp(epoch as i64, 0)
        .map(|dt| {
            dt.with_timezone(&Local)
                .format("%Y-%m-%d %H:%M:%S")
                .to_string()
        })
        .unwrap_or_default()
}

fn append_csv_row(out: &mut String, cols: &[&str]) {
    for (i, c) in cols.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push('"');
        out.push_str(&c.replace('"', "\"\""));
        out.push('"');
    }
    out.push_str("\r\n");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::geoip::GeoIpResolver;

    #[test]
    fn app_key_prefers_path() {
        assert_eq!(
            app_key_from(r"C:\App\a.exe", "a.exe"),
            r"c:\app\a.exe"
        );
        assert_eq!(app_key_from("", "chrome.exe"), "name:chrome.exe");
    }

    #[test]
    fn baseline_diff_only_records_new_pairs() {
        let mut rt = WatchRuntime::start();
        let c_base = ConnectionInfo::new(
            "TCP",
            "ESTABLISHED",
            "10.0.0.5",
            Some(50000),
            "1.1.1.1",
            Some(443),
            Some(100),
            "base.exe",
        )
        .with_app_path(r"C:\base.exe");
        rt.start_baseline(&[c_base.clone()], 1, false);
        assert_eq!(rt.baseline_counts(), (1, 1));

        let c_new = ConnectionInfo::new(
            "TCP",
            "ESTABLISHED",
            "10.0.0.5",
            Some(50001),
            "8.8.8.8",
            Some(53),
            Some(200),
            "new.exe",
        )
        .with_app_path(r"C:\new.exe");

        let resolver = GeoIpResolver::start(None);
        let geo = crate::api::GeoSnapshot {
            origin: resolver.get_origin(),
            pending_count: 0,
            locations: Vec::new(),
            ip_map: HashMap::new(),
            domain_map: HashMap::new(),
            db_status: resolver.status(),
        };
        let sec = SecurityEngine::start();
        rt.ingest(2, &[c_base, c_new], &geo, &sec);
        assert!(rt.endpoints.contains_key(&(
            r"c:\new.exe".into(),
            "8.8.8.8".into()
        )));
        assert!(!rt.endpoints.contains_key(&(
            r"c:\base.exe".into(),
            "1.1.1.1".into()
        )));
    }

    #[test]
    fn app_track_records_matching_app_including_lan() {
        let mut rt = WatchRuntime::start();
        let c = ConnectionInfo::new(
            "TCP",
            "ESTABLISHED",
            "10.0.0.5",
            Some(50000),
            "192.168.1.10",
            Some(445),
            Some(100),
            "tracked.exe",
        )
        .with_app_path(r"C:\tracked.exe");
        let other = ConnectionInfo::new(
            "TCP",
            "ESTABLISHED",
            "10.0.0.5",
            Some(50001),
            "8.8.8.8",
            Some(53),
            Some(200),
            "other.exe",
        )
        .with_app_path(r"C:\other.exe");

        rt.start_app_track(r"C:\tracked.exe", "tracked.exe", 1, true)
            .unwrap();
        let resolver = GeoIpResolver::start(None);
        let geo = crate::api::GeoSnapshot {
            origin: resolver.get_origin(),
            pending_count: 0,
            locations: Vec::new(),
            ip_map: HashMap::new(),
            domain_map: HashMap::new(),
            db_status: resolver.status(),
        };
        let sec = SecurityEngine::start();
        rt.ingest(1, &[c, other], &geo, &sec);
        assert!(rt.endpoints.contains_key(&(
            r"c:\tracked.exe".into(),
            "192.168.1.10".into()
        )));
        assert!(!rt.endpoints.contains_key(&(
            r"c:\other.exe".into(),
            "8.8.8.8".into()
        )));
    }
}
