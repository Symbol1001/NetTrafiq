//! Embedded telemetry engine + direct in-memory UI snapshot + optional local HTTP API (127.0.0.1 only).

use crate::collector::{NetworkSnapshot, WindowsCollector, ALL_INTERFACES};
use crate::dns_cache::LocalDnsCache;
use crate::enforce::{
    kill_tcp_connection, EnforceSnapshot, WindowsWfpEnforceService,
};
use crate::geoip::{normalize_ip, GeoDbStatus, GeoIpResolver, GeoLocation};
use crate::geoip_download::{load_geoip_settings, save_geoip_settings};
use crate::policy::{PolicyEngine, PolicyRule, PolicySummary};
use crate::risk_notify::RiskNotifyHub;
use crate::security::SecurityEngine;
use crate::storage::{app_data_dir, AppTrafficSummary, HistoryBucket, TrafficStore};
use chrono::Local;
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use tiny_http::{Header, Method, Response, Server};

pub const WORLD_COUNTRIES_JSON: &str = include_str!("../assets/world_countries.json");
const ICON_SVG: &str = include_str!("../assets/icon.svg");
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, Serialize)]
pub struct NewAppAlert {
    pub process_name: String,
    pub app_path: String,
    pub direction: String,
    pub remote_addr: String,
    pub host_id: String,
    pub ts: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct GeoLocationSummary {
    pub key: String,
    pub country: String,
    pub country_code: String,
    pub region: String,
    pub city: String,
    pub label: String,
    pub lat: Option<f64>,
    pub lon: Option<f64>,
    pub isp: String,
    pub conn_count: usize,
    pub in_count: usize,
    pub out_count: usize,
    pub rx_rate: f64,
    pub tx_rate: f64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub ip_count: usize,
    pub ips: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct GeoSnapshot {
    pub origin: GeoLocation,
    pub pending_count: usize,
    pub locations: Vec<GeoLocationSummary>,
    pub ip_map: HashMap<String, GeoLocation>,
    pub domain_map: HashMap<String, String>,
    pub db_status: GeoDbStatus,
}

#[derive(Debug, Clone)]
pub struct LiveUiFrame {
    pub sample_seq: u64,
    pub latest: Option<NetworkSnapshot>,
    pub rx_series: Vec<f64>,
    pub tx_series: Vec<f64>,
    pub peak_rx: f64,
    pub peak_tx: f64,
    pub today_rx: u64,
    pub today_tx: u64,
    pub alerts: Vec<NewAppAlert>,
    pub uptime_sec: f64,
}

pub struct LiveState {
    pub sample_seq: u64,
    pub latest: Option<NetworkSnapshot>,
    pub rx_series: VecDeque<f64>,
    pub tx_series: VecDeque<f64>,
    pub peak_rx: f64,
    pub peak_tx: f64,
    pub today_rx: u64,
    pub today_tx: u64,
    pub alerts: VecDeque<NewAppAlert>,
}

pub struct DesktopEngine {
    pub port: u16,
    pub http_active: AtomicBool,
    pub api_token: Mutex<Option<String>>,
    /// Desired collector sleep interval in milliseconds (1000 active / 1000 idle also ok).
    pub sample_interval_ms: AtomicU64,
    pub start_instant: Instant,
    pub live: Mutex<LiveState>,
    pub store: TrafficStore,
    pub policy: PolicyEngine,
    pub enforce: WindowsWfpEnforceService,
    pub geoip: Arc<GeoIpResolver>,
    pub dns_cache: Arc<LocalDnsCache>,
    pub security: Arc<SecurityEngine>,
    pub risk_notify: Arc<RiskNotifyHub>,
    pub stopping: AtomicBool,
}

impl DesktopEngine {
    pub fn start(port: u16) -> Result<Arc<Self>, String> {
        let store = TrafficStore::open(None).map_err(|e| format!("traffic db: {e}"))?;
        let policy = PolicyEngine::open(None).map_err(|e| format!("policy db: {e}"))?;
        let enforce = WindowsWfpEnforceService::from_env();
        let geoip = GeoIpResolver::start(None);
        let dns_cache = Arc::new(LocalDnsCache::new());
        let security = SecurityEngine::start();
        let risk_notify = Arc::new(RiskNotifyHub::new());
        // Windows default: always linked to Defender.
        // If NetTrafiq_* count ≠ policy Deny count, Defender wins (import into policy).
        if enforce.is_enabled() {
            if let Some(msg) =
                crate::enforce::reconcile_deny_policy_from_firewall(&policy, &enforce)
            {
                eprintln!("[nettrafiq] {msg}");
            }
            let rules = policy.list_rules();
            if enforce.is_admin() {
                // Ensure OS firewall on + re-apply Deny (idempotent with imported rules).
                let _ = enforce.set_enabled(true, &rules);
            }
            // Non-admin: policy may have been imported; Defender writes on deny via UAC.
        }
        let (today_rx, today_tx) = store.get_today_totals();
        store.prune_retention();

        let engine = Arc::new(Self {
            port,
            http_active: AtomicBool::new(false),
            api_token: Mutex::new(None),
            sample_interval_ms: AtomicU64::new(1000),
            start_instant: Instant::now(),
            live: Mutex::new(LiveState {
                sample_seq: 0,
                latest: None,
                rx_series: VecDeque::with_capacity(240),
                tx_series: VecDeque::with_capacity(240),
                peak_rx: 0.0,
                peak_tx: 0.0,
                today_rx,
                today_tx,
                alerts: VecDeque::with_capacity(50),
            }),
            store,
            policy,
            enforce,
            geoip,
            dns_cache,
            security,
            risk_notify,
            stopping: AtomicBool::new(false),
        });

        // Initial synchronous sample so the native UI has live host data on frame 1
        let mut collector = WindowsCollector::new();
        let _ = collector.sample(false);
        let first_snap = collector.sample(true);
        engine.ingest_snapshot(first_snap);

        // Background Windows Win32 telemetry collector thread (interval adapts for tray idle)
        let bg_engine = Arc::clone(&engine);
        thread::spawn(move || {
            let mut ticks: u64 = 0;
            while !bg_engine.stopping.load(Ordering::Relaxed) {
                let ms = bg_engine
                    .sample_interval_ms
                    .load(Ordering::Relaxed)
                    .clamp(250, 5000);
                thread::sleep(Duration::from_millis(ms));
                if bg_engine.stopping.load(Ordering::Relaxed) {
                    break;
                }
                ticks += 1;
                bg_engine.dns_cache.refresh_if_due();
                let snap = collector.sample(true);
                bg_engine.ingest_snapshot(snap);
                bg_engine.risk_notify.observe(&bg_engine);
                if ticks % 5 == 0 {
                    bg_engine.store.flush();
                    let (rx_t, tx_t) = bg_engine.store.get_today_totals();
                    if let Ok(mut live) = bg_engine.live.lock() {
                        live.today_rx = rx_t;
                        live.today_tx = tx_t;
                    }
                }
                if ticks % 3600 == 0 {
                    bg_engine.store.prune_retention();
                }
            }
            bg_engine.store.flush();
        });

        // Local HTTP REST API is opt-in (settings / NETTRAFIQ_HTTP=1). Default: off.
        let settings = load_geoip_settings();
        let force_http = matches!(
            std::env::var("NETTRAFIQ_HTTP")
                .or_else(|_| std::env::var("NETMON_HTTP"))
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase()
                .as_str(),
            "1" | "true" | "yes" | "on"
        );
        let force_no_http = matches!(
            std::env::var("NETTRAFIQ_NO_HTTP")
                .or_else(|_| std::env::var("NETMON_NO_HTTP"))
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase()
                .as_str(),
            "1" | "true" | "yes"
        );
        let enable_http = !force_no_http && (force_http || settings.enable_local_api);
        if enable_http && port > 0 {
            spawn_local_http(Arc::clone(&engine));
        }

        Ok(engine)
    }

    pub fn set_sample_interval_ms(&self, ms: u64) {
        self.sample_interval_ms
            .store(ms.clamp(250, 5000), Ordering::Relaxed);
    }

    fn api_token_path() -> std::path::PathBuf {
        app_data_dir().join("api_token.txt")
    }

    fn ensure_api_token(&self) -> String {
        if let Ok(guard) = self.api_token.lock() {
            if let Some(t) = guard.as_ref() {
                return t.clone();
            }
        }
        let path = Self::api_token_path();
        let token = if let Ok(existing) = fs::read_to_string(&path) {
            let t = existing.trim().to_string();
            if t.len() >= 16 {
                t
            } else {
                uuid::Uuid::new_v4().simple().to_string()
            }
        } else {
            uuid::Uuid::new_v4().simple().to_string()
        };
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = fs::write(&path, format!("{token}\n"));
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            use std::process::Command;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            let user = std::env::var("USERNAME").unwrap_or_else(|_| "*S-1-5-32-545".into());
            let _ = Command::new("icacls")
                .args([
                    path.to_string_lossy().as_ref(),
                    "/inheritance:r",
                    "/grant:r",
                    &format!("{user}:(R,W)"),
                ])
                .creation_flags(CREATE_NO_WINDOW)
                .output();
        }
        if let Ok(mut guard) = self.api_token.lock() {
            *guard = Some(token.clone());
        }
        token
    }

    /// Stop collector and flush DB. Does **not** clear `NetTrafiq_*` firewall rules
    /// so Deny stays in effect after quit (rules are removed only on uninstall,
    /// explicit「關閉連動」, or `NETTRAFIQ_ENFORCE=0` sync path).
    pub fn stop(&self) {
        self.stopping.store(true, Ordering::SeqCst);
        self.store.flush();
    }

    /// Same as [`Self::stop`] — kept for elevated-relaunch call sites.
    pub fn stop_for_elevated_relaunch(&self) {
        self.stop();
    }

    pub fn http_url(&self) -> Option<String> {
        if self.http_active.load(Ordering::Relaxed) {
            Some(format!("http://127.0.0.1:{}", self.port))
        } else {
            None
        }
    }

    pub fn api_token_for_ui(&self) -> Option<String> {
        if self.http_active.load(Ordering::Relaxed) {
            Some(self.ensure_api_token())
        } else {
            None
        }
    }

    pub fn set_local_api_enabled(self: &Arc<Self>, enable: bool) {
        let mut settings = load_geoip_settings();
        settings.enable_local_api = enable;
        save_geoip_settings(&settings);
        if enable {
            spawn_local_http(Arc::clone(self));
        } else {
            // tiny_http has no graceful shutdown; mark inactive and refuse new auth.
            self.http_active.store(false, Ordering::SeqCst);
        }
    }

    fn ingest_snapshot(&self, snap: NetworkSnapshot) {
        let mut deltas: Vec<(&str, u64, u64)> = Vec::new();
        let mut delta_rx_sum: u64 = 0;
        let mut delta_tx_sum: u64 = 0;
        for (name, m) in &snap.interfaces {
            if !m.info.is_loopback && (m.rx_bytes_delta > 0 || m.tx_bytes_delta > 0) {
                deltas.push((name.as_str(), m.rx_bytes_delta, m.tx_bytes_delta));
                delta_rx_sum = delta_rx_sum.saturating_add(m.rx_bytes_delta);
                delta_tx_sum = delta_tx_sum.saturating_add(m.tx_bytes_delta);
            }
        }
        if !deltas.is_empty() {
            self.store.record_deltas(&deltas);
        }

        // Persist measured per-app TCP EStats deltas (rate * elapsed) into SQLite.
        if snap.elapsed_sec > 0.0 {
            let mut app_deltas: Vec<(&str, &str, u64, u64)> = Vec::new();
            for a in &snap.app_traffic {
                if a.measured_conn_count == 0 {
                    continue;
                }
                let path_key = if a.app_path.is_empty() {
                    a.process_name.as_str()
                } else {
                    a.app_path.as_str()
                };
                let rx = (a.rx_rate * snap.elapsed_sec).max(0.0).round() as u64;
                let tx = (a.tx_rate * snap.elapsed_sec).max(0.0).round() as u64;
                if rx > 0 || tx > 0 {
                    app_deltas.push((path_key, a.process_name.as_str(), rx, tx));
                }
            }
            if !app_deltas.is_empty() {
                self.store.record_app_deltas(&app_deltas);
            }
        }

        let mut new_alerts: Vec<NewAppAlert> = Vec::new();
        for c in &snap.connections {
            if c.process_name.is_empty() || c.process_name == "-" || c.process_name == "?" {
                continue;
            }
            if c.direction != "OUT" && c.direction != "IN" {
                continue;
            }
            if self.policy.note_app_seen(&c.process_name, &c.app_path) {
                new_alerts.push(NewAppAlert {
                    process_name: c.process_name.clone(),
                    app_path: c.app_path.clone(),
                    direction: c.direction.clone(),
                    remote_addr: c.remote_addr.clone(),
                    host_id: snap.hostname.clone(),
                    ts: snap.wall_time,
                });
            }
        }

        let mut live = self.live.lock().unwrap();
        let rx = snap.aggregate.rx_rate;
        let tx = snap.aggregate.tx_rate;
        if rx > live.peak_rx {
            live.peak_rx = rx;
        }
        if tx > live.peak_tx {
            live.peak_tx = tx;
        }
        live.today_rx = live.today_rx.saturating_add(delta_rx_sum);
        live.today_tx = live.today_tx.saturating_add(delta_tx_sum);
        if live.rx_series.len() >= 240 {
            live.rx_series.pop_front();
        }
        if live.tx_series.len() >= 240 {
            live.tx_series.pop_front();
        }
        live.rx_series.push_back(rx);
        live.tx_series.push_back(tx);
        for alert in new_alerts {
            if live.alerts.len() >= 50 {
                live.alerts.pop_back();
            }
            live.alerts.push_front(alert);
        }
        live.latest = Some(snap);
        live.sample_seq = live.sample_seq.wrapping_add(1);
    }

    // -----------------------------------------------------------------------
    // Direct in-memory accessors for Native GPU UI (zero HTTP / zero JSON)
    // -----------------------------------------------------------------------

    pub fn sample_seq(&self) -> u64 {
        self.live.lock().unwrap().sample_seq
    }

    pub fn ui_frame(&self) -> LiveUiFrame {
        let live = self.live.lock().unwrap();
        LiveUiFrame {
            sample_seq: live.sample_seq,
            latest: live.latest.clone(),
            rx_series: live.rx_series.iter().copied().collect(),
            tx_series: live.tx_series.iter().copied().collect(),
            peak_rx: live.peak_rx,
            peak_tx: live.peak_tx,
            today_rx: live.today_rx,
            today_tx: live.today_tx,
            alerts: live.alerts.iter().cloned().collect(),
            uptime_sec: self.start_instant.elapsed().as_secs_f64(),
        }
    }

    pub fn geo_snapshot(&self) -> GeoSnapshot {
        let conns = {
            let live = self.live.lock().unwrap();
            match &live.latest {
                Some(snap) => snap.connections.clone(),
                None => Vec::new(),
            }
        };

        let ips: Vec<String> = conns
            .iter()
            .map(|c| normalize_ip(&c.remote_addr))
            .filter(|s| !s.is_empty())
            .collect();
        let (geo_map, pending_count) = self.geoip.lookup_many(&ips);
        let origin = self.geoip.get_origin();

        struct Bucket {
            key: String,
            country: String,
            country_code: String,
            region: String,
            city: String,
            label: String,
            lat: Option<f64>,
            lon: Option<f64>,
            isp: String,
            conn_count: usize,
            in_count: usize,
            out_count: usize,
            rx_rate: f64,
            tx_rate: f64,
            rx_bytes: u64,
            tx_bytes: u64,
            ips: HashSet<String>,
        }

        let mut grouped: HashMap<String, Bucket> = HashMap::new();
        for c in &conns {
            let rip = normalize_ip(&c.remote_addr);
            let Some(geo) = geo_map.get(&rip) else {
                continue;
            };
            if geo.scope != "public" || !geo.resolved {
                continue;
            }
            let key = format!("{}|{}|{}", geo.country_code, geo.region, geo.city);
            let b = grouped.entry(key.clone()).or_insert_with(|| Bucket {
                key,
                country: geo.country.clone(),
                country_code: geo.country_code.clone(),
                region: geo.region.clone(),
                city: geo.city.clone(),
                label: geo.label.clone(),
                lat: geo.lat,
                lon: geo.lon,
                isp: geo.isp.clone(),
                conn_count: 0,
                in_count: 0,
                out_count: 0,
                rx_rate: 0.0,
                tx_rate: 0.0,
                rx_bytes: 0,
                tx_bytes: 0,
                ips: HashSet::new(),
            });
            b.conn_count += 1;
            if c.direction == "IN" {
                b.in_count += 1;
            } else if c.direction == "OUT" {
                b.out_count += 1;
            }
            b.rx_rate += c.rx_rate;
            b.tx_rate += c.tx_rate;
            b.rx_bytes += c.rx_bytes;
            b.tx_bytes += c.tx_bytes;
            b.ips.insert(rip);
        }

        let mut locs: Vec<Bucket> = grouped.into_values().collect();
        locs.sort_by(|a, b| {
            (b.rx_rate + b.tx_rate)
                .partial_cmp(&(a.rx_rate + a.tx_rate))
                .unwrap_or(std::cmp::Ordering::Equal)
                .then(b.conn_count.cmp(&a.conn_count))
                .then((b.rx_bytes + b.tx_bytes).cmp(&(a.rx_bytes + a.tx_bytes)))
        });

        let locations = locs
            .into_iter()
            .map(|b| {
                let mut ip_list: Vec<String> = b.ips.into_iter().collect();
                ip_list.sort();
                let ip_count = ip_list.len();
                ip_list.truncate(15);
                GeoLocationSummary {
                    key: b.key,
                    country: b.country,
                    country_code: b.country_code,
                    region: b.region,
                    city: b.city,
                    label: b.label,
                    lat: b.lat,
                    lon: b.lon,
                    isp: b.isp,
                    conn_count: b.conn_count,
                    in_count: b.in_count,
                    out_count: b.out_count,
                    rx_rate: round2(b.rx_rate),
                    tx_rate: round2(b.tx_rate),
                    rx_bytes: b.rx_bytes,
                    tx_bytes: b.tx_bytes,
                    ip_count,
                    ips: ip_list,
                }
            })
            .collect();

        GeoSnapshot {
            origin,
            pending_count,
            locations,
            ip_map: geo_map,
            domain_map: self.dns_cache.snapshot(),
            db_status: self.geoip.status(),
        }
    }

    pub fn get_history(&self, period: &str) -> Vec<HistoryBucket> {
        self.store.get_history(period)
    }

    pub fn get_top_apps(&self, today_only: bool, limit: usize) -> Vec<AppTrafficSummary> {
        self.store.get_top_apps(today_only, limit)
    }

    pub fn policy_overview(&self) -> (PolicySummary, Vec<PolicyRule>, EnforceSnapshot) {
        (
            self.policy.summary(),
            self.policy.list_rules(),
            self.enforce.snapshot(),
        )
    }

    pub fn require_admin_for_policy_edit(&self) -> Result<(), String> {
        if self.enforce.is_admin() {
            Ok(())
        } else {
            Err(
                "需以系統管理員身分執行才能封鎖程式／IP 或修改防火牆政策。請至「提升權限」重啟為管理員。"
                    .into(),
            )
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn remember_rule(
        &self,
        process_name: &str,
        app_path: &str,
        remote_ip: &str,
        direction: &str,
        action: &str,
        ttl_sec: Option<i64>,
        note: &str,
    ) -> Result<(PolicyRule, EnforceSnapshot), String> {
        self.require_admin_for_policy_edit()?;
        let resolved_domain = self.dns_cache.lookup(remote_ip).unwrap_or_default();
        let rule = self.policy.remember_connection_with_domain(
            process_name,
            app_path,
            remote_ip,
            &resolved_domain,
            direction,
            action,
            ttl_sec,
            note,
        );
        let enf = self.enforce.sync_rule(&rule)?;
        if rule.action.eq_ignore_ascii_case("deny") {
            let _ = self.cut_matching_tcp(
                &rule.app_path,
                &rule.process_name,
                app_wide_remote_filter(&rule.remote_cidr),
            );
        }
        Ok((rule, enf))
    }

    pub fn upsert_rule(&self, rule: PolicyRule) -> Result<(PolicyRule, EnforceSnapshot), String> {
        self.require_admin_for_policy_edit()?;
        let saved = self.policy.upsert_rule(rule);
        let enf = self.enforce.sync_rule(&saved)?;
        if saved.action.eq_ignore_ascii_case("deny") && saved.enabled && !saved.is_expired() {
            let _ = self.cut_matching_tcp(
                &saved.app_path,
                &saved.process_name,
                app_wide_remote_filter(&saved.remote_cidr),
            );
        }
        Ok((saved, enf))
    }

    /// Kill IPv4 ESTABLISHED TCP matching app (and optional remote filter).
    /// `remote_filter=None` means all remotes for that app (app-wide deny).
    pub fn cut_matching_tcp(
        &self,
        app_path: &str,
        process_name: &str,
        remote_filter: Option<&str>,
    ) -> usize {
        let conns = {
            let live = self.live.lock().unwrap();
            live.latest
                .as_ref()
                .map(|s| s.connections.clone())
                .unwrap_or_default()
        };
        let mut n = 0usize;
        for c in conns {
            if !c.proto.starts_with("TCP") || c.status != "ESTABLISHED" {
                continue;
            }
            // SetTcpEntry is IPv4-only
            if c.remote_addr.contains(':') && !c.remote_addr.contains('.') {
                continue;
            }
            let app_ok = if !app_path.trim().is_empty() {
                c.app_path.eq_ignore_ascii_case(app_path.trim())
            } else if !process_name.trim().is_empty() {
                c.process_name.eq_ignore_ascii_case(process_name.trim())
            } else {
                false
            };
            if !app_ok {
                continue;
            }
            if let Some(filter) = remote_filter {
                if !remote_addr_matches_filter(&c.remote_addr, filter) {
                    continue;
                }
            }
            if kill_tcp_connection(
                &c.local_addr,
                c.local_port,
                &c.remote_addr,
                c.remote_port,
            )
            .is_ok()
            {
                n += 1;
            }
        }
        n
    }

    pub fn set_active_firewall(&self, enable: bool) -> Result<EnforceSnapshot, String> {
        self.require_admin_for_policy_edit()?;
        let rules = self.policy.list_rules();
        self.enforce.set_enabled(enable, &rules)
    }

    pub fn delete_rule(&self, id: &str) -> Result<bool, String> {
        self.require_admin_for_policy_edit()?;
        if self.policy.delete_rule(id) {
            let _ = self.enforce.drop_rule(id);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    pub fn dismiss_alerts(&self) {
        if let Ok(mut live) = self.live.lock() {
            live.alerts.clear();
        }
    }

    // -----------------------------------------------------------------------
    // Local HTTP REST API JSON builders (compatible with docs/api-and-policy.md)
    // -----------------------------------------------------------------------

    pub fn json_health(&self) -> Value {
        let has_host = self.live.lock().unwrap().latest.is_some();
        json!({
            "status": "ok",
            "version": APP_VERSION,
            "platform": "windows-native-gpu",
            "ui": "egui-native",
            "hosts_total": if has_host { 1 } else { 0 },
            "hosts_online": if has_host { 1 } else { 0 },
            "uptime_sec": (self.start_instant.elapsed().as_secs_f64() * 10.0).round() / 10.0,
        })
    }

    pub fn json_hosts(&self) -> Value {
        let (today_rx, today_tx) = self.store.get_today_totals();
        let live = self.live.lock().unwrap();
        let rx_series: Vec<f64> = live
            .rx_series
            .iter()
            .rev()
            .take(90)
            .copied()
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .map(round2)
            .collect();
        let tx_series: Vec<f64> = live
            .tx_series
            .iter()
            .rev()
            .take(90)
            .copied()
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .map(round2)
            .collect();
        let alerts: Vec<NewAppAlert> = live.alerts.iter().take(10).cloned().collect();

        let mut hosts = Vec::new();
        let mut total_rx = 0.0;
        let mut total_tx = 0.0;
        let mut total_conns = 0usize;

        if let Some(snap) = &live.latest {
            total_rx = snap.aggregate.rx_rate;
            total_tx = snap.aggregate.tx_rate;
            total_conns = snap.connections.len();
            let iface_count = snap
                .interfaces
                .values()
                .filter(|m| !m.info.is_loopback)
                .count();
            hosts.push(json!({
                "host_id": snap.hostname,
                "hostname": snap.hostname,
                "status": "ONLINE",
                "age_sec": 0.0,
                "ip": snap.primary_ip(),
                "remote_ip": "",
                "os_info": snap.os_info,
                "interface_count": iface_count,
                "rx_rate": round2(snap.aggregate.rx_rate),
                "tx_rate": round2(snap.aggregate.tx_rate),
                "rx_pps": round1(snap.aggregate.rx_pps),
                "tx_pps": round1(snap.aggregate.tx_pps),
                "peak_rx_rate": round2(live.peak_rx),
                "peak_tx_rate": round2(live.peak_tx),
                "tcp_established": snap.tcp_states.get("ESTABLISHED").copied().unwrap_or(0),
                "connections_total": total_conns,
                "in_count": snap.direction_stats.in_count,
                "out_count": snap.direction_stats.out_count,
                "in_rx_rate": round2(snap.direction_stats.in_rx_rate),
                "in_tx_rate": round2(snap.direction_stats.in_tx_rate),
                "out_rx_rate": round2(snap.direction_stats.out_rx_rate),
                "out_tx_rate": round2(snap.direction_stats.out_tx_rate),
                "today_rx_bytes": today_rx,
                "today_tx_bytes": today_tx,
                "alert": false,
            }));
        }

        json!({
            "version": APP_VERSION,
            "timestamp": Local::now().format("%Y-%m-%dT%H:%M:%S").to_string(),
            "uptime_sec": round1(self.start_instant.elapsed().as_secs_f64()),
            "online_count": hosts.len(),
            "stale_count": 0,
            "offline_count": 0,
            "total_rx_rate": round2(total_rx),
            "total_tx_rate": round2(total_tx),
            "total_connections": total_conns,
            "today_rx_bytes": today_rx,
            "today_tx_bytes": today_tx,
            "alert_hosts": [],
            "cluster_rx_series": rx_series,
            "cluster_tx_series": tx_series,
            "hosts": hosts,
            "desktop_local_mode": true,
            "policy": self.policy.summary(),
            "new_app_alerts": alerts,
        })
    }

    pub fn json_host_detail(&self, host_id: &str) -> Option<Value> {
        let (today_rx, today_tx) = self.store.get_today_totals();
        let live = self.live.lock().unwrap();
        let snap = live.latest.as_ref()?;
        if host_id != snap.hostname && host_id != "ALL_HOSTS" {
            return None;
        }
        let rx_series: Vec<f64> = live
            .rx_series
            .iter()
            .rev()
            .take(90)
            .copied()
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .map(round2)
            .collect();
        let tx_series: Vec<f64> = live
            .tx_series
            .iter()
            .rev()
            .take(90)
            .copied()
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .map(round2)
            .collect();

        let conns: Vec<Value> = snap
            .connections
            .iter()
            .take(500)
            .map(|c| {
                json!({
                    "proto": c.proto,
                    "status": c.status,
                    "direction": c.direction,
                    "local_addr": c.local_addr,
                    "local_port": c.local_port,
                    "remote_addr": c.remote_addr,
                    "remote_port": c.remote_port,
                    "pid": c.pid,
                    "process_name": c.process_name,
                    "app_path": c.app_path,
                    "rx_bytes": c.rx_bytes,
                    "tx_bytes": c.tx_bytes,
                    "rx_rate": round2(c.rx_rate),
                    "tx_rate": round2(c.tx_rate),
                })
            })
            .collect();

        Some(json!({
            "host_id": snap.hostname,
            "status": "ONLINE",
            "age_sec": 0.0,
            "today_rx_bytes": today_rx,
            "today_tx_bytes": today_tx,
            "rx_series": rx_series,
            "tx_series": tx_series,
            "report": {
                "host_id": snap.hostname,
                "hostname": snap.hostname,
                "os_info": snap.os_info,
                "agent_version": APP_VERSION,
                "reported_at": snap.wall_time,
                "uptime_sec": snap.uptime_sec,
                "selected_interface": ALL_INTERFACES,
                "alert": false,
                "alert_mbps": 0.0,
                "rx_bytes_today": today_rx,
                "tx_bytes_today": today_tx,
                "aggregate": snap.aggregate,
                "interfaces": snap.interfaces,
                "tcp_states": snap.tcp_states,
                "connections_total": snap.connections.len(),
                "direction_stats": snap.direction_stats,
                "connections": conns,
            }
        }))
    }

    pub fn json_geo(&self, host_id: &str) -> Value {
        let hostname = self
            .live
            .lock()
            .unwrap()
            .latest
            .as_ref()
            .map(|s| s.hostname.clone())
            .unwrap_or_else(|| "local".into());
        let geo = self.geo_snapshot();
        let locations: Vec<Value> = geo
            .locations
            .into_iter()
            .map(|b| {
                json!({
                    "key": b.key,
                    "country": b.country,
                    "country_code": b.country_code,
                    "region": b.region,
                    "city": b.city,
                    "label": b.label,
                    "lat": b.lat,
                    "lon": b.lon,
                    "isp": b.isp,
                    "conn_count": b.conn_count,
                    "in_count": b.in_count,
                    "out_count": b.out_count,
                    "rx_rate": b.rx_rate,
                    "tx_rate": b.tx_rate,
                    "rx_bytes": b.rx_bytes,
                    "tx_bytes": b.tx_bytes,
                    "ip_count": b.ip_count,
                    "ips": b.ips,
                    "hosts": [hostname],
                })
            })
            .collect();

        json!({
            "host_id": host_id,
            "origin": geo.origin,
            "pending_count": geo.pending_count,
            "db_status": geo.db_status,
            "locations": locations,
            "ip_map": geo.ip_map,
        })
    }
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

fn send_json(req: tiny_http::Request, status: u16, value: Value) {
    let body = serde_json::to_string(&value).unwrap_or_else(|_| "{}".into());
    let header = Header::from_bytes("Content-Type", "application/json; charset=utf-8").unwrap();
    let _ = req.respond(Response::from_string(body).with_status_code(status).with_header(header));
}

fn send_static(req: tiny_http::Request, body: &'static str, content_type: &str) {
    let header = Header::from_bytes("Content-Type", content_type).unwrap();
    let _ = req.respond(Response::from_string(body).with_status_code(200).with_header(header));
}

fn parse_query(url: &str) -> (&str, HashMap<String, String>) {
    let (path, qs) = match url.split_once('?') {
        Some((p, q)) => (p, q),
        None => (url, ""),
    };
    let mut map = HashMap::new();
    for pair in qs.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(k.to_string(), percent_decode(v));
        }
    }
    (path, map)
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(hex);
                i += 3;
                continue;
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn spawn_local_http(engine: Arc<DesktopEngine>) {
    if engine.http_active.load(Ordering::Relaxed) || engine.port == 0 {
        return;
    }
    let _token = engine.ensure_api_token();
    let bind_addr = format!("127.0.0.1:{}", engine.port);
    match Server::http(&bind_addr) {
        Ok(server) => {
            engine.http_active.store(true, Ordering::Relaxed);
            eprintln!(
                "[nettrafiq] local HTTP API on http://127.0.0.1:{}/api/v1/health (Bearer token in {})",
                engine.port,
                DesktopEngine::api_token_path().display()
            );
            thread::spawn(move || {
                for request in server.incoming_requests() {
                    if engine.stopping.load(Ordering::Relaxed)
                        || !engine.http_active.load(Ordering::Relaxed)
                    {
                        break;
                    }
                    let eng = Arc::clone(&engine);
                    thread::spawn(move || handle_request(eng, request));
                }
            });
        }
        Err(err) => {
            eprintln!("[nettrafiq] optional local HTTP API unavailable on {bind_addr}: {err}");
        }
    }
}

fn extract_bearer_token(req: &tiny_http::Request) -> Option<String> {
    for h in req.headers() {
        let field = h.field.as_str().as_str();
        if field.eq_ignore_ascii_case("Authorization") {
            let v = h.value.as_str().trim();
            if let Some(rest) = v
                .strip_prefix("Bearer ")
                .or_else(|| v.strip_prefix("bearer "))
            {
                return Some(rest.trim().to_string());
            }
        }
        if field.eq_ignore_ascii_case("X-NetTrafiq-Token") {
            return Some(h.value.as_str().trim().to_string());
        }
    }
    None
}

fn handle_request(engine: Arc<DesktopEngine>, mut req: tiny_http::Request) {
    if !engine.http_active.load(Ordering::Relaxed) {
        let _ = req.respond(Response::from_string("API disabled").with_status_code(503));
        return;
    }
    let path_check = req.url().to_string();
    let (path_only, query) = parse_query(&path_check);
    // Health remains open so local discovery still works; everything else needs the token.
    let needs_auth = path_only != "/api/v1/health" && path_only != "/" && path_only != "/desktop";
    if needs_auth {
        let expected = engine.ensure_api_token();
        let provided = extract_bearer_token(&req)
            .or_else(|| query.get("token").cloned())
            .unwrap_or_default();
        if provided != expected {
            let _ = req.respond(Response::from_string("unauthorized").with_status_code(401));
            return;
        }
    }
    let url = req.url().to_string();
    let method = req.method().clone();
    let (raw_path, query) = parse_query(&url);
    let path = raw_path.trim_end_matches('/');
    let path = if path.is_empty() { "/" } else { path };

    match method {
        Method::Get => match path {
            "/" | "/desktop" => send_json(
                req,
                200,
                json!({
                    "app": "NetTrafiq — Real-Time Network Visibility & Control",
                    "name": "NetTrafiq",
                    "subtitle": "Real-Time Network Visibility & Control",
                    "version": APP_VERSION,
                    "endpoints": [
                        "/api/v1/health",
                        "/api/v1/hosts",
                        "/api/v1/geo",
                        "/api/v1/history",
                        "/api/v1/policy"
                    ]
                }),
            ),
            "/world-countries.json" => {
                send_static(req, WORLD_COUNTRIES_JSON, "application/json; charset=utf-8")
            }
            "/icon.svg" => send_static(req, ICON_SVG, "image/svg+xml; charset=utf-8"),
            "/api/v1/health" => send_json(req, 200, engine.json_health()),
            "/api/v1/hosts" => send_json(req, 200, engine.json_hosts()),
            "/api/v1/history" => {
                let period = query
                    .get("period")
                    .map(String::as_str)
                    .filter(|p| matches!(*p, "hourly" | "daily" | "monthly"))
                    .unwrap_or("daily");
                let host_id = query
                    .get("host_id")
                    .cloned()
                    .unwrap_or_else(|| "ALL_HOSTS".into());
                let buckets = engine.store.get_history(period);
                send_json(
                    req,
                    200,
                    json!({
                        "period": period,
                        "host_id": host_id,
                        "buckets": buckets,
                    }),
                );
            }
            "/api/v1/geo" => {
                let host_id = query
                    .get("host_id")
                    .cloned()
                    .unwrap_or_else(|| "ALL_HOSTS".into());
                send_json(req, 200, engine.json_geo(&host_id));
            }
            "/api/v1/policy" => {
                let alerts: Vec<NewAppAlert> = engine.live.lock().unwrap().alerts.iter().cloned().collect();
                send_json(
                    req,
                    200,
                    json!({
                        "summary": engine.policy.summary(),
                        "rules": engine.policy.list_rules(),
                        "new_app_alerts": alerts,
                        "desktop_local_mode": true,
                        "enforce": engine.enforce.snapshot(),
                    }),
                );
            }
            p if p.starts_with("/api/v1/hosts/") => {
                let host_id = percent_decode(&p["/api/v1/hosts/".len()..]);
                match engine.json_host_detail(&host_id) {
                    Some(v) => send_json(req, 200, v),
                    None => send_json(req, 404, json!({ "error": "host_not_found" })),
                }
            }
            p if p.starts_with("/api/v1/policy/") => {
                let id = percent_decode(&p["/api/v1/policy/".len()..]);
                match engine.policy.get_rule(&id) {
                    Some(r) => send_json(req, 200, json!(r)),
                    None => send_json(req, 404, json!({ "error": "rule_not_found" })),
                }
            }
            _ => send_json(req, 404, json!({ "error": "not_found" })),
        },
        Method::Post => {
            let mut body = String::new();
            let _ = req.as_reader().read_to_string(&mut body);
            let payload: Value = match serde_json::from_str(&body) {
                Ok(v) => v,
                Err(_) => {
                    send_json(req, 400, json!({ "error": "invalid_json" }));
                    return;
                }
            };
            match path {
                "/api/v1/policy/remember" => {
                    let process_name = payload
                        .get("process_name")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let app_path = payload.get("app_path").and_then(Value::as_str).unwrap_or("");
                    let remote_ip = payload
                        .get("remote_ip")
                        .or_else(|| payload.get("remote_cidr"))
                        .or_else(|| payload.get("remote_addr"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let direction = payload
                        .get("direction")
                        .and_then(Value::as_str)
                        .unwrap_or("out");
                    let action = payload
                        .get("action")
                        .and_then(Value::as_str)
                        .unwrap_or("ask");
                    let ttl_sec = payload.get("ttl_sec").and_then(Value::as_i64);
                    let note = payload.get("note").and_then(Value::as_str).unwrap_or("");

                    match engine.remember_rule(
                        process_name,
                        app_path,
                        remote_ip,
                        direction,
                        action,
                        ttl_sec,
                        note,
                    ) {
                        Ok((rule, enf)) => send_json(
                            req,
                            200,
                            json!({ "status": "saved", "rule": rule, "enforce": enf }),
                        ),
                        Err(e) => send_json(req, 403, json!({ "error": e })),
                    }
                }
                "/api/v1/policy" => match serde_json::from_value::<PolicyRule>(payload) {
                    Ok(r) => match engine.upsert_rule(r) {
                        Ok((saved, enf)) => send_json(
                            req,
                            200,
                            json!({ "status": "saved", "rule": saved, "enforce": enf }),
                        ),
                        Err(e) => send_json(req, 403, json!({ "error": e })),
                    },
                    Err(_) => send_json(req, 400, json!({ "error": "invalid_rule" })),
                },
                "/api/v1/policy/evaluate" => {
                    let process_name = payload
                        .get("process_name")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let app_path = payload.get("app_path").and_then(Value::as_str).unwrap_or("");
                    let remote_ip = payload
                        .get("remote_ip")
                        .or_else(|| payload.get("remote_addr"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let direction = payload
                        .get("direction")
                        .and_then(Value::as_str)
                        .unwrap_or("out");
                    let dec = engine
                        .policy
                        .evaluate(process_name, app_path, remote_ip, direction);
                    send_json(req, 200, json!(dec));
                }
                _ => send_json(req, 404, json!({ "error": "not_found" })),
            }
        }
        Method::Delete => {
            if let Some(id) = path.strip_prefix("/api/v1/policy/") {
                let decoded = percent_decode(id);
                match engine.delete_rule(&decoded) {
                    Ok(true) => {
                        let enf = engine.enforce.snapshot();
                        send_json(
                            req,
                            200,
                            json!({ "status": "deleted", "id": decoded, "enforce": enf }),
                        );
                    }
                    Ok(false) => send_json(req, 404, json!({ "error": "rule_not_found" })),
                    Err(e) => send_json(req, 403, json!({ "error": e })),
                }
            } else {
                send_json(req, 404, json!({ "error": "not_found" }));
            }
        }
        _ => send_json(req, 405, json!({ "error": "method_not_allowed" })),
    }
}

fn app_wide_remote_filter(remote_cidr: &str) -> Option<&str> {
    let c = remote_cidr.trim();
    if c.is_empty() || c == "*" || c == "0.0.0.0/0" || c == "::/0" {
        None
    } else {
        Some(c)
    }
}

fn remote_addr_matches_filter(remote_addr: &str, filter: &str) -> bool {
    let filter = filter.trim();
    if filter.is_empty() || filter == "*" || filter == "0.0.0.0/0" || filter == "::/0" {
        return true;
    }
    let ip = normalize_ip(remote_addr);
    let base = filter
        .split_once('/')
        .map(|(a, _)| a)
        .unwrap_or(filter)
        .trim();
    ip == base || ip == normalize_ip(base) || remote_addr == filter
}
