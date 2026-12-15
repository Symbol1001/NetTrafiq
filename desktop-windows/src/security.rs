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
    pub update_recommended: bool,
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
}

pub struct SecurityEngine {
    intel: Mutex<ThreatIntelData>,
    sig_cache: Mutex<HashMap<String, SignatureStatus>>,
    sig_pending: Mutex<HashSet<String>>,
    update_state: Arc<Mutex<IntelUpdateSnapshot>>,
}

impl SecurityEngine {
    pub fn start() -> Arc<Self> {
        let _ = fs::create_dir_all(threat_intel_dir());
        let intel = load_local_threat_intel();
        Arc::new(Self {
            intel: Mutex::new(intel),
            sig_cache: Mutex::new(HashMap::new()),
            sig_pending: Mutex::new(HashSet::new()),
            update_state: Arc::new(Mutex::new(IntelUpdateSnapshot::default())),
        })
    }

    pub fn reload_intel(&self) -> ThreatIntelStatus {
        let loaded = load_local_threat_intel();
        *self.intel.lock().unwrap() = loaded;
        self.intel_status()
    }

    pub fn intel_status(&self) -> ThreatIntelStatus {
        let g = self.intel.lock().unwrap();
        let update_recommended = is_intel_stale(g.ips.len(), g.cidrs.len(), g.last_updated_epoch, 1);
        ThreatIntelStatus {
            ip_count: g.ips.len(),
            cidr_count: g.cidrs.len(),
            feed_files: g.feed_files.clone(),
            intel_dir: threat_intel_dir().to_string_lossy().into_owned(),
            last_updated: g.last_updated.clone(),
            last_updated_epoch: g.last_updated_epoch,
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
        let is_script = is_script_or_lolbin(&proc_lower);
        let risky_dir = detect_high_risk_path(&path_lower);
        let non_std_port = c
            .remote_port
            .map(|p| !is_standard_outbound_port(p))
            .unwrap_or(false);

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

        // 5. Explicitly suspicious classic C2 / backdoor ports even on unknown signature
        if let Some(p) = c.remote_port {
            if is_notorious_c2_port(p) && c.direction == "OUT" {
                reasons.push(format!("連向常見遠控／後門埠口 ({p})"));
                if level < RiskLevel::High {
                    level = RiskLevel::High;
                }
            }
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
        1337 | 4444 | 4445 | 5555 | 6666 | 6667 | 7777 | 8444 | 9001 | 9050 | 31337
    )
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
            if let Ok(text) = fs::read_to_string(&path) {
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

    ThreatIntelData {
        ips,
        cidrs,
        feed_files,
        last_updated,
        last_updated_epoch,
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

    #[cfg(windows)]
    #[test]
    fn verifies_windows_system_binary_signature_offline() {
        let status = verify_authenticode_offline(r"C:\Windows\System32\notepad.exe");
        assert_eq!(status, SignatureStatus::Signed);
    }
}
