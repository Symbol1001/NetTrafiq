//! Offline C2 Threat Intel blocklist, Authenticode signature verifier, and connection risk analyzer.
//!
//! 100% offline by default (zero outbound traffic). Threat Intel feeds are ONLY downloaded when
//! the user explicitly clicks "更新 C2 威脅情資" in the Security tab or Tools menu.

use crate::collector::ConnectionInfo;
use crate::geoip::{classify_ip_scope, normalize_ip};
use crate::storage::app_data_dir;
use ipnet::IpNet;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub enum RiskLevel {
    Safe = 0,
    Medium = 1,
    High = 2,
    Critical = 3,
}

impl RiskLevel {
    pub fn label(self) -> &'static str {
        match self {
            Self::Critical => "C2 高危",
            Self::High => "高風險",
            Self::Medium => "留意",
            Self::Safe => "正常",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum SignatureStatus {
    Signed,
    Unsigned,
    Unknown,
}

impl SignatureStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Signed => "已簽章",
            Self::Unsigned => "無數位簽章",
            Self::Unknown => "未知",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ConnectionRisk {
    pub level: RiskLevel,
    pub signature: SignatureStatus,
    pub threat_feed: Option<String>,
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ThreatIntelStatus {
    pub ip_count: usize,
    pub cidr_count: usize,
    pub feed_files: Vec<String>,
    pub intel_dir: String,
    pub last_updated: Option<String>,
    pub last_updated_epoch: Option<u64>,
    /// Days since newest feed mtime (None when unknown / empty).
    pub age_days: Option<u64>,
    /// Combined SHA-256 of loaded feed files (empty when none).
    pub feeds_sha256: Option<String>,
    /// True when empty or age ≥ 7 days (UI yellow warning; does not auto-download).
    pub update_recommended: bool,
}

/// Toggleable offline detection rules (persisted via settings.json).
#[derive(Debug, Clone, Serialize, serde::Deserialize)]
pub struct DetectionConfig {
    #[serde(default = "default_true_flag")]
    pub rule_first_outbound: bool,
    #[serde(default = "default_true_flag")]
    pub rule_multi_target: bool,
    #[serde(default = "default_true_flag")]
    pub rule_tunnel_ports: bool,
    #[serde(default = "default_true_flag")]
    pub rule_weak_signature: bool,
    #[serde(default = "default_true_flag")]
    pub rule_parent_chain: bool,
    /// Rolling window (seconds) for multi-target fan-out.
    #[serde(default = "default_multi_window")]
    pub multi_target_window_secs: u64,
    /// Distinct public remotes within the window to raise Medium/High.
    #[serde(default = "default_multi_threshold")]
    pub multi_target_threshold: usize,
}

fn default_true_flag() -> bool {
    true
}
fn default_multi_window() -> u64 {
    60
}
fn default_multi_threshold() -> usize {
    8
}

impl Default for DetectionConfig {
    fn default() -> Self {
        Self {
            rule_first_outbound: true,
            rule_multi_target: true,
            rule_tunnel_ports: true,
            rule_weak_signature: true,
            rule_parent_chain: true,
            multi_target_window_secs: default_multi_window(),
            multi_target_threshold: default_multi_threshold(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct TrustAllowlist {
    pub apps: HashSet<String>,
    pub ips: HashSet<String>,
}

impl TrustAllowlist {
    pub fn from_lists(apps: &[String], ips: &[String]) -> Self {
        Self {
            apps: apps
                .iter()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect(),
            ips: ips
                .iter()
                .map(|s| normalize_ip(s).to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect(),
        }
    }

    pub fn trusts_app(&self, app_path: &str, process_name: &str) -> bool {
        let path = app_path.trim().to_ascii_lowercase();
        let name = process_name.trim().to_ascii_lowercase();
        (!path.is_empty() && self.apps.contains(&path))
            || (!name.is_empty() && self.apps.contains(&name))
    }

    pub fn trusts_ip(&self, ip: &str) -> bool {
        let n = normalize_ip(ip).to_ascii_lowercase();
        !n.is_empty() && self.ips.contains(&n)
    }
}

struct AppFanoutWindow {
    started_epoch: f64,
    remotes: HashSet<String>,
    countries: HashSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IntelUpdatePhase {
    Idle,
    Running,
    Done,
    Failed,
}

#[derive(Debug, Clone)]
pub struct IntelUpdateSnapshot {
    pub phase: IntelUpdatePhase,
    pub step_index: usize,
    pub step_total: usize,
    pub message: String,
}

impl Default for IntelUpdateSnapshot {
    fn default() -> Self {
        Self {
            phase: IntelUpdatePhase::Idle,
            step_index: 0,
            step_total: 3,
            message: String::new(),
        }
    }
}

pub fn threat_intel_dir() -> PathBuf {
    app_data_dir().join("threat_intel")
}

struct ThreatIntelData {
    ips: HashMap<IpAddr, String>,
    cidrs: Vec<(IpNet, String)>,
    feed_files: Vec<String>,
    last_updated: Option<String>,
    last_updated_epoch: Option<u64>,
    feeds_sha256: Option<String>,
}

pub struct SecurityEngine {
    intel: Mutex<ThreatIntelData>,
    sig_cache: Mutex<HashMap<String, SignatureStatus>>,
    sig_pending: Mutex<HashSet<String>>,
    update_state: Arc<Mutex<IntelUpdateSnapshot>>,
    detection: Mutex<DetectionConfig>,
    allowlist: Mutex<TrustAllowlist>,
    /// App keys that have already made a public OUT (persisted).
    seen_outbound: Mutex<HashSet<String>>,
    fanout: Mutex<HashMap<String, AppFanoutWindow>>,
}

impl SecurityEngine {
    pub fn start() -> Arc<Self> {
        let _ = fs::create_dir_all(threat_intel_dir());
        let intel = load_local_threat_intel();
        let seen = load_seen_outbound();
        Arc::new(Self {
            intel: Mutex::new(intel),
            sig_cache: Mutex::new(HashMap::new()),
            sig_pending: Mutex::new(HashSet::new()),
            update_state: Arc::new(Mutex::new(IntelUpdateSnapshot::default())),
            detection: Mutex::new(DetectionConfig::default()),
            allowlist: Mutex::new(TrustAllowlist::default()),
            seen_outbound: Mutex::new(seen),
            fanout: Mutex::new(HashMap::new()),
        })
    }

    pub fn set_detection_config(&self, cfg: DetectionConfig) {
        *self.detection.lock().unwrap() = cfg;
    }

    pub fn detection_config(&self) -> DetectionConfig {
        self.detection.lock().unwrap().clone()
    }

    pub fn set_allowlist(&self, allow: TrustAllowlist) {
        *self.allowlist.lock().unwrap() = allow;
    }

    pub fn allowlist(&self) -> TrustAllowlist {
        self.allowlist.lock().unwrap().clone()
    }

    pub fn reload_intel(&self) -> ThreatIntelStatus {
        let loaded = load_local_threat_intel();
        *self.intel.lock().unwrap() = loaded;
        self.intel_status()
    }

    pub fn intel_status(&self) -> ThreatIntelStatus {
        let g = self.intel.lock().unwrap();
        let age_days = g.last_updated_epoch.map(age_days_since);
        // Yellow warning at ≥7 days (plan); auto-update interval remains user-configurable.
        let update_recommended =
            is_intel_stale(g.ips.len(), g.cidrs.len(), g.last_updated_epoch, 7);
        ThreatIntelStatus {
            ip_count: g.ips.len(),
            cidr_count: g.cidrs.len(),
            feed_files: g.feed_files.clone(),
            intel_dir: threat_intel_dir().to_string_lossy().into_owned(),
            last_updated: g.last_updated.clone(),
            last_updated_epoch: g.last_updated_epoch,
            age_days,
            feeds_sha256: g.feeds_sha256.clone(),
            update_recommended,
        }
    }

    pub fn needs_update(&self, interval_days: u32) -> bool {
        let g = self.intel.lock().unwrap();
        is_intel_stale(
            g.ips.len(),
            g.cidrs.len(),
            g.last_updated_epoch,
            interval_days.max(1),
        )
    }

    pub fn reset_update_state(&self) {
        let mut st = self.update_state.lock().unwrap();
        if st.phase != IntelUpdatePhase::Running {
            *st = IntelUpdateSnapshot::default();
        }
    }

    pub fn update_snapshot(&self) -> IntelUpdateSnapshot {
        self.update_state.lock().unwrap().clone()
    }

    pub fn match_threat_ip(&self, ip_str: &str) -> Option<String> {
        let cleaned = normalize_ip(ip_str);
        let Ok(addr) = cleaned.parse::<IpAddr>() else {
            return None;
        };
        let g = self.intel.lock().unwrap();
        if let Some(feed) = g.ips.get(&addr) {
            return Some(feed.clone());
        }
        for (net, feed) in &g.cidrs {
            if net.contains(&addr) {
                return Some(feed.clone());
            }
        }
        None
    }

    /// Look up cached Authenticode signature status; queues background offline `WinVerifyTrust` if unseen.
    pub fn check_signature_cached(self: &Arc<Self>, app_path: &str) -> SignatureStatus {
        let trimmed = app_path.trim();
        if trimmed.is_empty() {
            return SignatureStatus::Unknown;
        }
        let key = trimmed.to_ascii_lowercase();
        if let Some(&status) = self.sig_cache.lock().unwrap().get(&key) {
            return status;
        }

        // Queue asynchronous offline WinVerifyTrust so UI frames never stall on disk I/O
        let should_spawn = self.sig_pending.lock().unwrap().insert(key.clone());
        if should_spawn {
            let engine = Arc::clone(self);
            let path_owned = trimmed.to_string();
            thread::spawn(move || {
                let status = verify_authenticode_offline(&path_owned);
                engine.sig_cache.lock().unwrap().insert(key.clone(), status);
                engine.sig_pending.lock().unwrap().remove(&key);
            });
        }
        SignatureStatus::Unknown
    }

    /// Evaluate security risk for a single connection (fast, zero-blocking, 100% offline).
    pub fn assess_connection(self: &Arc<Self>, c: &ConnectionInfo) -> ConnectionRisk {
        self.assess_connection_with_geo(c, None)
    }

    /// Same as [`assess_connection`] with optional geo country/label for multi-target scoring.
    pub fn assess_connection_with_geo(
        self: &Arc<Self>,
        c: &ConnectionInfo,
        geo_label: Option<&str>,
    ) -> ConnectionRisk {
        self.assess_connection_inner(c, geo_label, true)
    }

    /// Score a connection without recording first-outbound or fan-out state.
    /// Tray notifications use this so a hidden window does not consume the later UI assessment.
    pub fn assess_connection_preview(
        self: &Arc<Self>,
        c: &ConnectionInfo,
        geo_label: Option<&str>,
    ) -> ConnectionRisk {
        self.assess_connection_inner(c, geo_label, false)
    }

    fn assess_connection_inner(
        self: &Arc<Self>,
        c: &ConnectionInfo,
        geo_label: Option<&str>,
        commit: bool,
    ) -> ConnectionRisk {
        let signature = self.check_signature_cached(&c.app_path);
        let rip = normalize_ip(&c.remote_addr);
        let scope = classify_ip_scope(&rip);

        if scope != "public" || c.direction == "LISTEN" || c.direction == "LOCAL" {
            return ConnectionRisk {
                level: RiskLevel::Safe,
                signature,
                threat_feed: None,
                reasons: Vec::new(),
            };
        }

        // Trust allowlist: suppress scoring (noise reduction).
        {
            let al = self.allowlist.lock().unwrap();
            if al.trusts_ip(&rip) || al.trusts_app(&c.app_path, &c.process_name) {
                return ConnectionRisk {
                    level: RiskLevel::Safe,
                    signature,
                    threat_feed: None,
                    reasons: vec!["已標記為信任（allowlist）".into()],
                };
            }
        }

        let cfg = self.detection.lock().unwrap().clone();
        let mut reasons: Vec<String> = Vec::new();
        let mut level = RiskLevel::Safe;

        // 1. Offline C2 / Malicious IP Blocklist match -> CRITICAL
        let threat_feed = self.match_threat_ip(&rip);
        if let Some(ref feed) = threat_feed {
            level = RiskLevel::Critical;
            reasons.push(format!("命中離線 C2 / 惡意情資清單：{feed}"));
        }

        let proc_lower = c.process_name.to_ascii_lowercase();
        let path_lower = c.app_path.to_ascii_lowercase();
        let parent_lower = c.parent_process_name.to_ascii_lowercase();
        let app_key = crate::watch::app_key_from(&c.app_path, &c.process_name);
        let is_script = is_script_or_lolbin(&proc_lower);
        let risky_dir = detect_high_risk_path(&path_lower);
        let non_std_port = c
            .remote_port
            .map(|p| !is_standard_outbound_port(p))
            .unwrap_or(false);
        let now_epoch = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs_f64())
            .unwrap_or(0.0);

        // 2. High-risk execution directory (Temp / Downloads / AppData / node_modules / .venv)
        if let Some(dir_tag) = risky_dir {
            reasons.push(format!("執行檔位於高風險路徑 ({dir_tag})"));
            if level < RiskLevel::High {
                level = RiskLevel::High;
            }
        }

        // 3. Script interpreter / LOLBin making outbound public connection
        if is_script && c.direction == "OUT" {
            if non_std_port {
                reasons.push(format!(
                    "腳本／命令列工具 ({}) 連向非標準埠 {}",
                    c.process_name,
                    c.remote_port.unwrap_or(0)
                ));
                if level < RiskLevel::High {
                    level = RiskLevel::High;
                }
            } else {
                reasons.push(format!("腳本／直譯器 ({}) 主動對外連線", c.process_name));
                if level < RiskLevel::Medium {
                    level = RiskLevel::Medium;
                }
            }
        }

        // 4. Unsigned executable making public outbound connection
        if signature == SignatureStatus::Unsigned && c.direction == "OUT" {
            if non_std_port {
                reasons.push(format!(
                    "無數位簽章程式連向非標準埠 {}",
                    c.remote_port.unwrap_or(0)
                ));
                if level < RiskLevel::High {
                    level = RiskLevel::High;
                }
            } else {
                reasons.push("無數位簽章程式主動對外連線".into());
                if level < RiskLevel::Medium {
                    level = RiskLevel::Medium;
                }
            }
        }

        // 5. Classic C2 / tunnel / backdoor ports
        if let Some(p) = c.remote_port {
            if c.direction == "OUT" && is_notorious_c2_port(p) {
                reasons.push(format!("連向常見遠控／後門埠口 ({p})"));
                if level < RiskLevel::High {
                    level = RiskLevel::High;
                }
            }
            if cfg.rule_tunnel_ports && c.direction == "OUT" {
                if let Some(tag) = tunnel_or_anomalous_port_reason(p, &proc_lower, &path_lower) {
                    reasons.push(tag);
                    if level < RiskLevel::Medium {
                        level = RiskLevel::Medium;
                    }
                    if matches!(p, 4444 | 5555 | 1337) && level < RiskLevel::High {
                        level = RiskLevel::High;
                    }
                }
            }
        }

        // 6. First public outbound for a never-seen app_key
        if cfg.rule_first_outbound && c.direction == "OUT" && !app_key.is_empty() {
            let mut seen = self.seen_outbound.lock().unwrap();
            if !seen.contains(&app_key) {
                reasons.push("新程序首次對外連線".into());
                let bump = if risky_dir.is_some() || is_script || signature == SignatureStatus::Unsigned
                {
                    RiskLevel::High
                } else {
                    RiskLevel::Medium
                };
                if level < bump {
                    level = bump;
                }
                if commit {
                    seen.insert(app_key.clone());
                    save_seen_outbound(&seen);
                }
            }
        }

        // 7. Short-window multi-target fan-out (scan / spray)
        if commit
            && cfg.rule_multi_target
            && c.direction == "OUT"
            && !app_key.is_empty()
            && !rip.is_empty()
        {
            let window = cfg.multi_target_window_secs.max(5) as f64;
            let threshold = cfg.multi_target_threshold.max(3);
            let country = geo_label
                .map(|g| g.trim().to_string())
                .filter(|g| !g.is_empty() && g != "-")
                .unwrap_or_default();
            let mut fan = self.fanout.lock().unwrap();
            fan.retain(|_, w| now_epoch - w.started_epoch <= window * 2.0);
            let entry = fan.entry(app_key.clone()).or_insert_with(|| AppFanoutWindow {
                started_epoch: now_epoch,
                remotes: HashSet::new(),
                countries: HashSet::new(),
            });
            if now_epoch - entry.started_epoch > window {
                entry.started_epoch = now_epoch;
                entry.remotes.clear();
                entry.countries.clear();
            }
            entry.remotes.insert(rip.clone());
            if !country.is_empty() {
                // Keep country token coarse (before first comma / slash).
                let token = country
                    .split(|c| c == ',' || c == '/' || c == '·')
                    .next()
                    .unwrap_or(country.as_str())
                    .trim()
                    .to_string();
                if !token.is_empty() {
                    entry.countries.insert(token);
                }
            }
            let remote_n = entry.remotes.len();
            let country_n = entry.countries.len();
            if remote_n >= threshold || country_n >= 4 {
                reasons.push(format!(
                    "短時間連向多個遠端（{remote_n} IP／{country_n} 地點，{window:.0}s 視窗）"
                ));
                let bump = if remote_n >= threshold.saturating_mul(2) {
                    RiskLevel::High
                } else {
                    RiskLevel::Medium
                };
                if level < bump {
                    level = bump;
                }
            }
        }

        // 8. Weak-trust signature: signed but in risky / non-system path
        if cfg.rule_weak_signature
            && signature == SignatureStatus::Signed
            && c.direction == "OUT"
            && !is_well_known_signed_path(&path_lower)
        {
            let publisher_hint = if let Some(tag) = risky_dir {
                format!("低信任簽章（位於 {tag}）")
            } else {
                "低信任簽章（非系統／Program Files 路徑）".into()
            };
            reasons.push(publisher_hint);
            if level < RiskLevel::Medium {
                level = RiskLevel::Medium;
            }
        }

        // 9. Parent / script-chain coarse heuristic
        if cfg.rule_parent_chain
            && c.direction == "OUT"
            && risky_dir.is_some()
            && is_suspicious_parent(&parent_lower)
        {
            reasons.push(format!(
                "高風險路徑程式由可疑父程序啟動（{}）",
                if c.parent_process_name.is_empty() {
                    "?"
                } else {
                    c.parent_process_name.as_str()
                }
            ));
            if level < RiskLevel::High {
                level = RiskLevel::High;
            }
        }

        // Clear allowlist reason noise when we actually scored something else above
        // (trust path already returned early).
        if level == RiskLevel::Safe {
            reasons.clear();
        }

        ConnectionRisk {
            level,
            signature,
            threat_feed,
            reasons,
        }
    }

    /// Opt-in background download of free open-source C2/Malicious IP blocklists using WinHTTP.
    pub fn start_update_feeds(self: &Arc<Self>) {
        {
            let mut st = self.update_state.lock().unwrap();
            if st.phase == IntelUpdatePhase::Running {
                return;
            }
            st.phase = IntelUpdatePhase::Running;
            st.step_index = 0;
            st.step_total = 3;
            st.message = "正在下載免費開源 C2 / 威脅 IP 情資清單...".into();
        }

        let engine = Arc::clone(self);
        let state = Arc::clone(&self.update_state);

        thread::spawn(move || {
            let dir = threat_intel_dir();
            if let Err(err) = fs::create_dir_all(&dir) {
                let mut st = state.lock().unwrap();
                st.phase = IntelUpdatePhase::Failed;
                st.message = format!("無法建立情資目錄：{err}");
                return;
            }

            let feeds = [
                (
                    "feodotracker.abuse.ch",
                    "/downloads/ipblocklist_recommended.txt",
                    "feodo-c2.txt",
                    "abuse.ch Feodo C2",
                ),
                (
                    "www.spamhaus.org",
                    "/drop/drop.txt",
                    "spamhaus-drop.txt",
                    "Spamhaus DROP",
                ),
                (
                    "rules.emergingthreats.net",
                    "/blockrules/compromised-ips.txt",
                    "emerging-compromised.txt",
                    "Emerging Threats",
                ),
            ];

            let mut ok_count = 0usize;
            let mut errors: Vec<String> = Vec::new();

            for (idx, (host, path, filename, label)) in feeds.iter().enumerate() {
                {
                    let mut st = state.lock().unwrap();
                    st.step_index = idx + 1;
                    st.step_total = feeds.len();
                    st.message = format!("[{}/{}] 正在下載 {label}...", idx + 1, feeds.len());
                }
                match winhttp_get_text(host, path) {
                    Ok(body) => {
                        let dest = dir.join(filename);
                        let bytes = body.as_bytes();
                        if bytes.is_empty() {
                            errors.push(format!("{label}: empty response"));
                            continue;
                        }
                        if fs::write(&dest, bytes).is_ok() {
                            let digest = crate::integrity::sha256_bytes(bytes);
                            let _ = fs::write(
                                dir.join(format!("{filename}.sha256")),
                                format!("{digest}\n"),
                            );
                            ok_count += 1;
                        }
                    }
                    Err(e) => {
                        errors.push(format!("{label}: {e}"));
                    }
                }
            }

            let status = engine.reload_intel();
            let mut st = state.lock().unwrap();
            if ok_count > 0 {
                st.phase = IntelUpdatePhase::Done;
                st.message = format!(
                    "已完成更新（{ok_count}/{} 來源）：共載入 {} 個惡意 IP 與 {} 個惡意網段",
                    feeds.len(),
                    status.ip_count,
                    status.cidr_count
                );
            } else {
                st.phase = IntelUpdatePhase::Failed;
                st.message = format!("更新失敗：{}", errors.join("；"));
            }
        });
    }
}

fn is_standard_outbound_port(port: u16) -> bool {
    matches!(port, 53 | 80 | 123 | 443 | 853 | 5228 | 5223 | 993 | 465 | 587)
}

fn is_notorious_c2_port(port: u16) -> bool {
    matches!(
        port,
        1337 | 4444 | 4445 | 5555 | 6660 | 6661 | 6662 | 6663 | 6664 | 6665 | 6666
            | 6667 | 6668 | 6669 | 7777 | 8444 | 9001 | 9050 | 31337
    )
}

/// Extra tunnel / anomalous port heuristics (DNS over odd contexts, DoT, classic shells).
fn tunnel_or_anomalous_port_reason(
    port: u16,
    proc_lower: &str,
    path_lower: &str,
) -> Option<String> {
    match port {
        853 => Some("連向 DNS-over-TLS 埠 (853)".into()),
        53 if is_script_or_lolbin(proc_lower) || detect_high_risk_path(path_lower).is_some() => {
            Some("高風險／腳本程序使用 DNS 埠 (53)".into())
        }
        4444 | 5555 | 1337 => Some(format!("連向常見隧道／Shell 埠 ({port})")),
        p if (6660..=6669).contains(&p) => Some(format!("連向 IRC／隧道常見埠 ({p})")),
        _ => None,
    }
}

fn is_well_known_signed_path(path_lower: &str) -> bool {
    if path_lower.is_empty() {
        return false;
    }
    path_lower.contains("\\windows\\")
        || path_lower.contains("\\program files\\")
        || path_lower.contains("\\program files (x86)\\")
        || path_lower.starts_with("c:\\program files\\")
        || path_lower.starts_with("c:\\program files (x86)\\")
        || path_lower.starts_with("c:\\windows\\")
}

fn is_suspicious_parent(parent_lower: &str) -> bool {
    matches!(
        parent_lower,
        "explorer.exe"
            | "cmd.exe"
            | "powershell.exe"
            | "pwsh.exe"
            | "winword.exe"
            | "excel.exe"
            | "powerpnt.exe"
            | "outlook.exe"
            | "msedge.exe"
            | "chrome.exe"
            | "firefox.exe"
            | "iexplore.exe"
            | "runtimebroker.exe"
    )
}

fn seen_outbound_path() -> PathBuf {
    app_data_dir().join("seen_outbound_apps.json")
}

fn load_seen_outbound() -> HashSet<String> {
    let Ok(text) = fs::read_to_string(seen_outbound_path()) else {
        return HashSet::new();
    };
    serde_json::from_str::<Vec<String>>(&text)
        .unwrap_or_default()
        .into_iter()
        .map(|s| s.to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect()
}

fn save_seen_outbound(seen: &HashSet<String>) {
    let mut list: Vec<&String> = seen.iter().collect();
    list.sort();
    // Cap persistence so the file cannot grow without bound.
    let capped: Vec<&String> = list.into_iter().take(20_000).collect();
    if let Ok(json) = serde_json::to_string(&capped) {
        let path = seen_outbound_path();
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = fs::write(path, json);
    }
}

fn age_days_since(epoch: u64) -> u64 {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    now.saturating_sub(epoch) / 86_400
}

fn is_script_or_lolbin(proc_lower: &str) -> bool {
    matches!(
        proc_lower,
        "python.exe"
            | "python3.exe"
            | "pythonw.exe"
            | "node.exe"
            | "deno.exe"
            | "bun.exe"
            | "powershell.exe"
            | "pwsh.exe"
            | "cmd.exe"
            | "wscript.exe"
            | "cscript.exe"
            | "mshta.exe"
            | "certutil.exe"
            | "bitsadmin.exe"
            | "curl.exe"
            | "rundll32.exe"
            | "regsvr32.exe"
    )
}

fn detect_high_risk_path(path_lower: &str) -> Option<&'static str> {
    if path_lower.is_empty() {
        return None;
    }
    if path_lower.contains("\\appdata\\local\\temp\\") || path_lower.contains("\\windows\\temp\\") {
        return Some("Temp 暫存目錄");
    }
    if path_lower.contains("\\downloads\\") {
        return Some("Downloads 下載資料夾");
    }
    if path_lower.contains("\\node_modules\\") {
        return Some("node_modules");
    }
    if path_lower.contains("\\users\\public\\") {
        return Some("Users\\Public");
    }
    if path_lower.contains("\\recycle.bin\\") {
        return Some("資源回收桶");
    }
    None
}

fn parse_feed_content(feed_name: &str, text: &str, ips: &mut HashMap<IpAddr, String>, cidrs: &mut Vec<(IpNet, String)>) {
    for raw_line in text.lines() {
        // Strip comments (`#`, `;`)
        let line = raw_line
            .split('#')
            .next()
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        if line.is_empty() {
            continue;
        }
        // Take first whitespace/comma token
        let token = line
            .split(|c: char| c.is_whitespace() || c == ',')
            .next()
            .unwrap_or("")
            .trim();
        if token.is_empty() {
            continue;
        }
        if let Ok(ip) = token.parse::<IpAddr>() {
            ips.entry(ip).or_insert_with(|| feed_name.to_string());
        } else if let Ok(net) = token.parse::<IpNet>() {
            cidrs.push((net, feed_name.to_string()));
        }
    }
}

fn load_local_threat_intel() -> ThreatIntelData {
    let mut ips = HashMap::new();
    let mut cidrs = Vec::new();
    let mut feed_files = Vec::new();
    let mut newest_mtime: Option<std::time::SystemTime> = None;
    let mut hash_material = Vec::new();

    let dir = threat_intel_dir();
    if let Ok(entries) = fs::read_dir(&dir) {
        let mut files: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.is_file()
                    && p.extension()
                        .and_then(|e| e.to_str())
                        .map(|e| matches!(e.to_ascii_lowercase().as_str(), "txt" | "cidr" | "list" | "ipset"))
                        .unwrap_or(false)
            })
            .collect();
        files.sort();

        for path in files {
            let fname = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("blocklist")
                .to_string();
            let feed_label = match fname.as_str() {
                "feodo-c2.txt" => "Feodo C2",
                "spamhaus-drop.txt" => "Spamhaus DROP",
                "emerging-compromised.txt" => "Emerging Threats",
                other => other,
            };
            if let Ok(meta) = fs::metadata(&path) {
                if let Ok(mt) = meta.modified() {
                    if newest_mtime.map(|cur| mt > cur).unwrap_or(true) {
                        newest_mtime = Some(mt);
                    }
                }
            }
            if let Ok(bytes) = fs::read(&path) {
                // Prefer sidecar `{file}.sha256` written by updater; else hash file bytes.
                let sidecar = path.with_file_name(format!("{fname}.sha256"));
                let digest = fs::read_to_string(&sidecar)
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit()))
                    .unwrap_or_else(|| crate::integrity::sha256_bytes(&bytes));
                hash_material.push(format!("{fname}:{digest}"));
                let text = String::from_utf8_lossy(&bytes);
                parse_feed_content(feed_label, &text, &mut ips, &mut cidrs);
                feed_files.push(fname);
            }
        }
    }

    let last_updated_epoch = newest_mtime
        .and_then(|st| st.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs());

    let last_updated = newest_mtime.map(|st| {
        let dt: chrono::DateTime<chrono::Local> = st.into();
        dt.format("%Y-%m-%d %H:%M").to_string()
    });

    let feeds_sha256 = if hash_material.is_empty() {
        None
    } else {
        Some(crate::integrity::sha256_bytes(
            hash_material.join("\n").as_bytes(),
        ))
    };

    ThreatIntelData {
        ips,
        cidrs,
        feed_files,
        last_updated,
        last_updated_epoch,
        feeds_sha256,
    }
}

fn is_intel_stale(ip_count: usize, cidr_count: usize, last_epoch: Option<u64>, max_age_days: u32) -> bool {
    if ip_count == 0 && cidr_count == 0 {
        return true;
    }
    let Some(ts) = last_epoch else {
        return true;
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let max_age_secs = (max_age_days.max(1) as u64).saturating_mul(86_400);
    now.saturating_sub(ts) >= max_age_secs
}

/// Strictly offline Authenticode verification via Win32 `WinVerifyTrust` (embedded + Windows Catalog,
/// zero OCSP/CRL outbound calls).
#[cfg(windows)]
fn verify_authenticode_offline(app_path: &str) -> SignatureStatus {
    use std::ffi::c_void;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Security::Cryptography::Catalog::{
        CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2,
        CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext,
        CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext, CATALOG_INFO,
    };
    use windows_sys::Win32::Security::WinTrust::{
        WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO, WINTRUST_DATA,
        WINTRUST_DATA_0, WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_CATALOG,
        WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_REVOCATION_CHECK_NONE, WTD_STATEACTION_CLOSE,
        WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    };

    if !std::path::Path::new(app_path).is_file() {
        return SignatureStatus::Unknown;
    }
    let wide_path: Vec<u16> = app_path.encode_utf16().chain(std::iter::once(0)).collect();

    // 1. Check embedded PE Authenticode signature first (fast path for third-party signed apps)
    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: wide_path.as_ptr(),
        hFile: std::ptr::null_mut(),
        pgKnownSubject: std::ptr::null_mut(),
    };
    let mut data = WINTRUST_DATA {
        cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
        pPolicyCallbackData: std::ptr::null_mut(),
        pSIPClientData: std::ptr::null_mut(),
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 {
            pFile: &mut file_info,
        },
        dwStateAction: WTD_STATEACTION_VERIFY,
        hWVTStateData: std::ptr::null_mut(),
        pwszURLReference: std::ptr::null_mut(),
        dwProvFlags: WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL,
        dwUIContext: 0,
        pSignatureSettings: std::ptr::null_mut(),
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let status = unsafe {
        WinVerifyTrust(
            std::ptr::null_mut(),
            &mut action,
            (&mut data as *mut WINTRUST_DATA).cast::<c_void>(),
        )
    };
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    unsafe {
        let _ = WinVerifyTrust(
            std::ptr::null_mut(),
            &mut action,
            (&mut data as *mut WINTRUST_DATA).cast::<c_void>(),
        );
    }
    if status == 0 {
        return SignatureStatus::Signed;
    }

    // 2. Fallback: verify Windows Catalog signature (.cat) used by OS binaries (svchost, notepad, etc.)
    let Ok(file) = std::fs::File::open(app_path) else {
        return SignatureStatus::Unsigned;
    };
    let raw_handle = file.as_raw_handle();

    let algos: [&[u16]; 2] = [
        &[b'S' as u16, b'H' as u16, b'A' as u16, b'2' as u16, b'5' as u16, b'6' as u16, 0],
        &[b'S' as u16, b'H' as u16, b'A' as u16, b'1' as u16, 0],
    ];
    for algo in algos {
        unsafe {
            let mut cat_admin: isize = 0;
            if CryptCATAdminAcquireContext2(
                &mut cat_admin,
                std::ptr::null(),
                algo.as_ptr(),
                std::ptr::null(),
                0,
            ) == 0
            {
                continue;
            }

            let mut hash_len: u32 = 0;
            let _ = CryptCATAdminCalcHashFromFileHandle2(
                cat_admin,
                raw_handle,
                &mut hash_len,
                std::ptr::null_mut(),
                0,
            );
            if hash_len == 0 || hash_len > 256 {
                let _ = CryptCATAdminReleaseContext(cat_admin, 0);
                continue;
            }
            let mut hash_buf = vec![0u8; hash_len as usize];
            if CryptCATAdminCalcHashFromFileHandle2(
                cat_admin,
                raw_handle,
                &mut hash_len,
                hash_buf.as_mut_ptr(),
                0,
            ) == 0
            {
                let _ = CryptCATAdminReleaseContext(cat_admin, 0);
                continue;
            }

            let cat_info_handle = CryptCATAdminEnumCatalogFromHash(
                cat_admin,
                hash_buf.as_ptr(),
                hash_len,
                0,
                std::ptr::null_mut(),
            );
            if cat_info_handle == 0 {
                let _ = CryptCATAdminReleaseContext(cat_admin, 0);
                continue;
            }

            let mut cat_info: CATALOG_INFO = std::mem::zeroed();
            cat_info.cbStruct = std::mem::size_of::<CATALOG_INFO>() as u32;
            let ok_info = CryptCATCatalogInfoFromContext(cat_info_handle, &mut cat_info, 0);
            let mut verified = false;

            if ok_info != 0 {
                // Member tag = uppercase hex string of file hash
                let tag_str: String = hash_buf.iter().map(|b| format!("{b:02X}")).collect();
                let tag_w: Vec<u16> = tag_str.encode_utf16().chain(std::iter::once(0)).collect();

                let mut wtc = WINTRUST_CATALOG_INFO {
                    cbStruct: std::mem::size_of::<WINTRUST_CATALOG_INFO>() as u32,
                    dwCatalogVersion: 0,
                    pcwszCatalogFilePath: cat_info.wszCatalogFile.as_ptr(),
                    pcwszMemberTag: tag_w.as_ptr(),
                    pcwszMemberFilePath: wide_path.as_ptr(),
                    hMemberFile: raw_handle,
                    pbCalculatedFileHash: hash_buf.as_mut_ptr(),
                    cbCalculatedFileHash: hash_len,
                    pcCatalogContext: std::ptr::null_mut(),
                    hCatAdmin: cat_admin,
                };
                let mut cat_data = WINTRUST_DATA {
                    cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
                    pPolicyCallbackData: std::ptr::null_mut(),
                    pSIPClientData: std::ptr::null_mut(),
                    dwUIChoice: WTD_UI_NONE,
                    fdwRevocationChecks: WTD_REVOKE_NONE,
                    dwUnionChoice: WTD_CHOICE_CATALOG,
                    Anonymous: WINTRUST_DATA_0 { pCatalog: &mut wtc },
                    dwStateAction: WTD_STATEACTION_VERIFY,
                    hWVTStateData: std::ptr::null_mut(),
                    pwszURLReference: std::ptr::null_mut(),
                    dwProvFlags: WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL,
                    dwUIContext: 0,
                    pSignatureSettings: std::ptr::null_mut(),
                };
                let mut act2 = WINTRUST_ACTION_GENERIC_VERIFY_V2;
                let st2 = WinVerifyTrust(
                    std::ptr::null_mut(),
                    &mut act2,
                    (&mut cat_data as *mut WINTRUST_DATA).cast::<c_void>(),
                );
                cat_data.dwStateAction = WTD_STATEACTION_CLOSE;
                let _ = WinVerifyTrust(
                    std::ptr::null_mut(),
                    &mut act2,
                    (&mut cat_data as *mut WINTRUST_DATA).cast::<c_void>(),
                );
                verified = st2 == 0;
            }

            let _ = CryptCATAdminReleaseCatalogContext(cat_admin, cat_info_handle, 0);
            let _ = CryptCATAdminReleaseContext(cat_admin, 0);

            if verified {
                return SignatureStatus::Signed;
            }
        }
    }

    SignatureStatus::Unsigned
}

#[cfg(not(windows))]
fn verify_authenticode_offline(_app_path: &str) -> SignatureStatus {
    SignatureStatus::Unknown
}

#[cfg(windows)]
fn winhttp_get_text(host: &str, object_path: &str) -> Result<String, String> {
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::Networking::WinHttp::{
        WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest, WinHttpQueryHeaders,
        WinHttpReadData, WinHttpReceiveResponse, WinHttpSendRequest,
        WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_FLAG_SECURE, WINHTTP_QUERY_FLAG_NUMBER,
        WINHTTP_QUERY_STATUS_CODE,
    };

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    struct HInternet(*mut c_void);
    impl Drop for HInternet {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    WinHttpCloseHandle(self.0);
                }
            }
        }
    }

    let agent_w = to_wide("NetTrafiq/0.5 (Windows Offline Threat Intel Updater)");
    let host_w = to_wide(host);
    let path_w = to_wide(object_path);
    let verb_w = to_wide("GET");

    let session = HInternet(unsafe {
        WinHttpOpen(
            agent_w.as_ptr(),
            WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
            std::ptr::null(),
            std::ptr::null(),
            0,
        )
    });
    if session.0.is_null() {
        return Err(format!("WinHttpOpen 失敗 ({})", unsafe { GetLastError() }));
    }
    let connect = HInternet(unsafe { WinHttpConnect(session.0, host_w.as_ptr(), 443, 0) });
    if connect.0.is_null() {
        return Err(format!("無法連線至 {host}"));
    }
    let request = HInternet(unsafe {
        WinHttpOpenRequest(
            connect.0,
            verb_w.as_ptr(),
            path_w.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            WINHTTP_FLAG_SECURE,
        )
    });
    if request.0.is_null() {
        return Err("WinHttpOpenRequest 失敗".into());
    }
    if unsafe { WinHttpSendRequest(request.0, std::ptr::null(), 0, std::ptr::null(), 0, 0, 0) } == 0
    {
        return Err(format!("連線失敗 ({})", unsafe { GetLastError() }));
    }
    if unsafe { WinHttpReceiveResponse(request.0, std::ptr::null_mut()) } == 0 {
        return Err("伺服器未回應".into());
    }

    let mut status_code: u32 = 0;
    let mut slen = std::mem::size_of::<u32>() as u32;
    let ok_s = unsafe {
        WinHttpQueryHeaders(
            request.0,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            std::ptr::null(),
            (&mut status_code as *mut u32).cast::<c_void>(),
            &mut slen,
            std::ptr::null_mut(),
        )
    };
    if ok_s == 0 || status_code != 200 {
        return Err(format!("HTTP {status_code}"));
    }

    let mut out = Vec::new();
    let mut buf = [0u8; 32 * 1024];
    loop {
        let mut read_n: u32 = 0;
        let ok = unsafe {
            WinHttpReadData(
                request.0,
                buf.as_mut_ptr().cast::<c_void>(),
                buf.len() as u32,
                &mut read_n,
            )
        };
        if ok == 0 {
            return Err("讀取中斷".into());
        }
        if read_n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..read_n as usize]);
        // Cap single blocklist text feed at 16 MB for safety
        if out.len() > 16 * 1024 * 1024 {
            break;
        }
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

#[cfg(not(windows))]
fn winhttp_get_text(_host: &str, _object_path: &str) -> Result<String, String> {
    Err("WinHTTP is only available on Windows".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_feodo_and_spamhaus_blocklists() {
        let sample = "\
# Feodo Tracker C2
198.51.100.42
203.0.113.0/24 ; SBL123456
# comment line
192.0.2.77
";
        let mut ips = HashMap::new();
        let mut cidrs = Vec::new();
        parse_feed_content("TestFeed", sample, &mut ips, &mut cidrs);
        assert_eq!(ips.len(), 2);
        assert_eq!(cidrs.len(), 1);
        assert!(ips.contains_key(&"198.51.100.42".parse::<IpAddr>().unwrap()));
        assert!(cidrs[0].0.contains(&"203.0.113.99".parse::<IpAddr>().unwrap()));
    }

    #[test]
    fn flags_high_risk_paths_and_scripts() {
        assert!(detect_high_risk_path(r"c:\users\alice\downloads\tool.exe").is_some());
        assert!(detect_high_risk_path(r"c:\users\alice\appdata\local\temp\drop.exe").is_some());
        assert!(detect_high_risk_path(r"c:\program files\app\app.exe").is_none());
        assert!(is_script_or_lolbin("powershell.exe"));
        assert!(is_script_or_lolbin("python.exe"));
        assert!(!is_script_or_lolbin("chrome.exe"));
    }

    #[test]
    fn flags_tunnel_ports_and_suspicious_parents() {
        assert!(is_notorious_c2_port(4444));
        assert!(is_notorious_c2_port(6667));
        assert!(tunnel_or_anomalous_port_reason(853, "chrome.exe", r"c:\program files\google\chrome.exe").is_some());
        assert!(tunnel_or_anomalous_port_reason(
            53,
            "powershell.exe",
            r"c:\windows\system32\windowsPowershell\v1.0\powershell.exe"
        )
        .is_some());
        assert!(is_suspicious_parent("explorer.exe"));
        assert!(is_suspicious_parent("winword.exe"));
        assert!(!is_suspicious_parent("services.exe"));
        assert!(is_well_known_signed_path(r"c:\windows\system32\svchost.exe"));
        assert!(!is_well_known_signed_path(
            r"c:\users\alice\appdata\local\temp\evil.exe"
        ));
    }

    #[test]
    fn first_outbound_and_multi_target_rules() {
        let engine = SecurityEngine::start();
        engine.set_detection_config(DetectionConfig {
            rule_first_outbound: true,
            rule_multi_target: true,
            rule_tunnel_ports: false,
            rule_weak_signature: false,
            rule_parent_chain: false,
            multi_target_window_secs: 60,
            multi_target_threshold: 3,
        });
        // Isolate from any persisted seen set / allowlist.
        engine.seen_outbound.lock().unwrap().clear();
        engine.fanout.lock().unwrap().clear();
        engine.set_allowlist(TrustAllowlist::default());

        let mut c = ConnectionInfo::new(
            "TCP",
            "ESTABLISHED",
            "192.168.1.10",
            Some(50000),
            "203.0.113.10",
            Some(443),
            Some(4242),
            "brand-new-tool.exe",
        )
        .with_app_path(r"C:\Tools\brand-new-tool.exe");
        c.direction = "OUT".into();

        let preview = engine.assess_connection_preview(&c, None);
        assert!(
            preview.reasons.iter().any(|x| x.contains("首次對外")),
            "preview should report first outbound, got {:?}",
            preview.reasons
        );
        let r1 = engine.assess_connection(&c);
        assert!(
            r1.reasons.iter().any(|x| x.contains("首次對外")),
            "expected first-outbound reason, got {:?}",
            r1.reasons
        );
        assert!(r1.level >= RiskLevel::Medium);
        let preview_again = engine.assess_connection_preview(&c, None);
        assert!(
            !preview_again.reasons.iter().any(|x| x.contains("首次對外")),
            "committed assessment should consume first outbound"
        );

        // Second assessment of same app should not re-flag first-outbound.
        let r2 = engine.assess_connection(&c);
        assert!(!r2.reasons.iter().any(|x| x.contains("首次對外")));

        // Fan-out: three distinct remotes within window.
        for ip in ["203.0.113.11", "203.0.113.12", "198.51.100.9"] {
            c.remote_addr = ip.into();
            let r = engine.assess_connection_with_geo(&c, Some("US / Example"));
            if ip == "198.51.100.9" {
                assert!(
                    r.reasons.iter().any(|x| x.contains("多個遠端")),
                    "expected multi-target reason, got {:?}",
                    r.reasons
                );
                assert!(r.level >= RiskLevel::Medium);
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn verifies_windows_system_binary_signature_offline() {
        let status = verify_authenticode_offline(r"C:\Windows\System32\notepad.exe");
        assert_eq!(status, SignatureStatus::Signed);
    }
}
