//! On-demand offline GeoIP (`.mmdb`) downloader using Windows WinHTTP + `flate2`.
//!
//! Default behavior is 100% zero outbound traffic. Opt-in `auto_update_geoip` /
//! `auto_update_intel` only open the offline-DB reminder modal when due — downloads
//! never start until the user clicks Download / Update.

use crate::geoip::{geoip_dir, GeoIpResolver};
use crate::security::DetectionConfig;
use crate::storage::app_data_dir;
use crate::ui::i18n::Language;
use crate::ui::theme::ThemeMode;
use chrono::{Datelike, Local};
use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

fn default_intel_interval_days() -> u32 {
    1
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeoIpSettings {
    /// Opt-in: when local `.mmdb` is from an older month, open the offline-DB reminder (no silent download).
    #[serde(default)]
    pub auto_update_geoip: bool,
    /// Opt-in: when Threat IP feeds are due, open the offline-DB reminder (no silent download).
    #[serde(default)]
    pub auto_update_intel: bool,
    /// Periodic check interval in days for Threat IP auto-update (1, 3, or 7 days).
    #[serde(default = "default_intel_interval_days")]
    pub intel_update_interval_days: u32,
    /// Persisted UI theme (Dark / Light). Ignored while `follow_system_theme` is true.
    #[serde(default)]
    pub theme: ThemeMode,
    /// Follow Windows AppsUseLightTheme (default on).
    #[serde(default = "default_true")]
    pub follow_system_theme: bool,
    /// Opt-in local REST API on 127.0.0.1 (default off for desktop privacy).
    #[serde(default)]
    pub enable_local_api: bool,
    /// Persisted UI display language (zh-tw / zh-cn / en / ja).
    #[serde(default)]
    pub language: Language,
    /// Offline SecurityEngine detection toggles (all on by default).
    #[serde(default)]
    pub detection: DetectionConfig,
    /// Trusted app paths / process names (Live Risk noise reduction).
    #[serde(default)]
    pub trusted_apps: Vec<String>,
    /// Trusted remote IPs (Live Risk noise reduction).
    #[serde(default)]
    pub trusted_ips: Vec<String>,
    /// Opt-in: periodically remind to check GitHub Releases for app updates (default off).
    #[serde(default)]
    pub check_app_updates: bool,
    /// Last successful/attempted app update check (unix epoch seconds).
    #[serde(default)]
    pub last_app_update_check_epoch: Option<u64>,
    /// Last release tag the user dismissed / was shown (avoid re-prompting the same tag).
    #[serde(default)]
    pub dismissed_update_tag: Option<String>,
    /// Notify Critical / first-outbound while the main window is in the tray (default on).
    #[serde(default = "default_true")]
    pub risk_notify_tray: bool,
}

impl Default for GeoIpSettings {
    fn default() -> Self {
        Self {
            auto_update_geoip: false,
            auto_update_intel: false,
            intel_update_interval_days: default_intel_interval_days(),
            theme: ThemeMode::default(),
            follow_system_theme: true,
            enable_local_api: false,
            language: Language::default(),
            detection: DetectionConfig::default(),
            trusted_apps: Vec::new(),
            trusted_ips: Vec::new(),
            check_app_updates: false,
            last_app_update_check_epoch: None,
            dismissed_update_tag: None,
            risk_notify_tray: true,
        }
    }
}

fn settings_path() -> PathBuf {
    app_data_dir().join("settings.json")
}

pub fn load_geoip_settings() -> GeoIpSettings {
    std::fs::read_to_string(settings_path())
        .ok()
        .and_then(|s| serde_json::from_str::<GeoIpSettings>(&s).ok())
        .unwrap_or_default()
}

pub fn save_geoip_settings(settings: &GeoIpSettings) {
    let path = settings_path();
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(json_str) = serde_json::to_string_pretty(settings) {
        let _ = fs::write(path, json_str);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DownloadPhase {
    Idle,
    Running,
    UpToDate,
    Done,
    Cancelled,
    Failed,
}

#[derive(Debug, Clone)]
pub struct GeoDownloadSnapshot {
    pub phase: DownloadPhase,
    pub step_index: usize,
    pub step_total: usize,
    pub stage_label: String,
    pub downloaded_bytes: u64,
    pub total_bytes: Option<u64>,
    pub message: String,
    pub silent_background: bool,
}

impl Default for GeoDownloadSnapshot {
    fn default() -> Self {
        Self {
            phase: DownloadPhase::Idle,
            step_index: 0,
            step_total: 2,
            stage_label: String::new(),
            downloaded_bytes: 0,
            total_bytes: None,
            message: String::new(),
            silent_background: false,
        }
    }
}

pub struct GeoDownloadTask {
    state: Arc<Mutex<GeoDownloadSnapshot>>,
    cancel: Arc<AtomicBool>,
}

impl GeoDownloadTask {
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(GeoDownloadSnapshot::default())),
            cancel: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn snapshot(&self) -> GeoDownloadSnapshot {
        self.state.lock().unwrap().clone()
    }

    pub fn is_running(&self) -> bool {
        self.state.lock().unwrap().phase == DownloadPhase::Running
    }

    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::SeqCst);
    }

    pub fn reset(&self) {
        if !self.is_running() {
            *self.state.lock().unwrap() = GeoDownloadSnapshot::default();
        }
    }

    /// Check latest available DB-IP month (via lightweight `HEAD`) and download/decompress
    /// City Lite + ASN Lite into `%LOCALAPPDATA%\NetTrafiq\geoip\`, then hot-reload `GeoIpResolver`.
    ///
    /// If `force == false` and the local database already matches the latest available month,
    /// finishes immediately with `DownloadPhase::UpToDate` without re-downloading ~65 MB.
    pub fn start(&self, geoip: Arc<GeoIpResolver>, force: bool, silent_background: bool) {
        {
            let mut st = self.state.lock().unwrap();
            if st.phase == DownloadPhase::Running {
                return;
            }
            *st = GeoDownloadSnapshot {
                phase: DownloadPhase::Running,
                step_index: 1,
                step_total: 2,
                stage_label: "正在檢查 DB-IP 最新發行月份...".into(),
                downloaded_bytes: 0,
                total_bytes: None,
                message: String::new(),
                silent_background,
            };
        }
        self.cancel.store(false, Ordering::SeqCst);

        let state = Arc::clone(&self.state);
        let cancel = Arc::clone(&self.cancel);

        thread::spawn(move || {
            let dest_dir = geoip_dir();
            if let Err(err) = fs::create_dir_all(&dest_dir) {
                set_failed(&state, format!("無法建立 GeoIP 目錄：{err}"));
                return;
            }

            let cur_status = geoip.status();
            let months = recent_year_months();

            // Fast lightweight HEAD probe to discover the latest published DB-IP month
            let mut latest_ym: Option<String> = None;
            let mut last_probe_err = String::from("無法連線至 download.db-ip.com");
            for ym in &months {
                if cancel.load(Ordering::Relaxed) {
                    set_cancelled(&state);
                    return;
                }
                let path_url = format!("/free/dbip-city-lite-{ym}.mmdb.gz");
                match winhttp_head_exists("download.db-ip.com", &path_url) {
                    Ok(true) => {
                        latest_ym = Some(ym.clone());
                        break;
                    }
                    Ok(false) => continue,
                    Err(e) => {
                        last_probe_err = e;
                        break;
                    }
                }
            }

            let Some(target_ym) = latest_ym else {
                set_failed(&state, format!("檢查最新月份失敗：{last_probe_err}"));
                return;
            };

            // Skip ~65 MB download if local DB is already on the latest available month
            if !force
                && cur_status.city_loaded
                && cur_status.asn_loaded
                && cur_status.city_version_ym.as_deref() == Some(target_ym.as_str())
            {
                let mut st = state.lock().unwrap();
                st.phase = DownloadPhase::UpToDate;
                st.stage_label = "已是最新版本".into();
                st.message = format!(
                    "本機離線資料庫已是 DB-IP 最新月份（{target_ym}），無需重複下載。"
                );
                return;
            }

            let targets = [
                (1usize, "dbip-city-lite", "dbip-city-lite.mmdb", "City 地理資料庫"),
                (2usize, "dbip-asn-lite", "dbip-asn-lite.mmdb", "ASN / ISP 資料庫"),
            ];

            let mut staged_files: Vec<(PathBuf, PathBuf)> = Vec::new();

            for (step, prefix, out_name, display_name) in targets {
                if cancel.load(Ordering::Relaxed) {
                    cleanup_staged(&staged_files);
                    set_cancelled(&state);
                    return;
                }

                let gz_tmp = dest_dir.join(format!("{out_name}.gz.tmp"));
                let mmdb_tmp = dest_dir.join(format!("{out_name}.tmp"));
                let final_path = dest_dir.join(out_name);

                let path_url = format!("/free/{prefix}-{target_ym}.mmdb.gz");
                {
                    let mut st = state.lock().unwrap();
                    st.step_index = step;
                    st.stage_label = format!("[{step}/2] 正在下載 {display_name} ({target_ym})...");
                    st.downloaded_bytes = 0;
                    st.total_bytes = None;
                }

                match winhttp_download_https(
                    "download.db-ip.com",
                    &path_url,
                    &gz_tmp,
                    &state,
                    &cancel,
                ) {
                    Ok(()) => {}
                    Err(DownloadErr::Cancelled) => {
                        let _ = fs::remove_file(&gz_tmp);
                        cleanup_staged(&staged_files);
                        set_cancelled(&state);
                        return;
                    }
                    Err(DownloadErr::Error(msg)) => {
                        let _ = fs::remove_file(&gz_tmp);
                        if step == 1 {
                            cleanup_staged(&staged_files);
                            set_failed(&state, format!("下載 {display_name} 失敗：{msg}"));
                            return;
                        } else {
                            break;
                        }
                    }
                }

                {
                    let mut st = state.lock().unwrap();
                    st.stage_label = format!("[{step}/2] 正在解壓縮 {display_name}...");
                    st.downloaded_bytes = 0;
                    st.total_bytes = None;
                }
                if let Err(err) = decompress_gz(&gz_tmp, &mmdb_tmp, &cancel) {
                    let _ = fs::remove_file(&gz_tmp);
                    let _ = fs::remove_file(&mmdb_tmp);
                    cleanup_staged(&staged_files);
                    match err {
                        DownloadErr::Cancelled => set_cancelled(&state),
                        DownloadErr::Error(msg) => {
                            set_failed(&state, format!("解壓縮 {display_name} 失敗：{msg}"))
                        }
                    }
                    return;
                }
                let _ = fs::remove_file(&gz_tmp);
                staged_files.push((mmdb_tmp, final_path));
            }

            if cancel.load(Ordering::Relaxed) {
                cleanup_staged(&staged_files);
                set_cancelled(&state);
                return;
            }

            // Release any open mmap handles before replacing files on Windows, then hot-reload
            {
                let mut st = state.lock().unwrap();
                st.stage_label = "正在套用並熱重載離線資料庫...".into();
            }
            geoip.unload();

            for (tmp, dst) in &staged_files {
                let _ = fs::remove_file(dst);
                if let Err(err) = fs::rename(tmp, dst) {
                    let _ = fs::copy(tmp, dst);
                    let _ = fs::remove_file(tmp);
                    if !dst.exists() {
                        let _ = geoip.reload();
                        set_failed(&state, format!("寫入檔案失敗：{err}"));
                        return;
                    }
                }
            }

            let db_status = geoip.reload();
            let ver_tag = db_status
                .city_build_date
                .as_deref()
                .unwrap_or(target_ym.as_str());
            let summary = if db_status.city_loaded {
                let city = db_status
                    .city_db_type
                    .unwrap_or_else(|| "DBIP-City-Lite".into());
                if db_status.asn_loaded {
                    format!("已更新並載入：{city} ({ver_tag}) + ASN（之後完全離線運作）")
                } else {
                    format!("已更新並載入：{city} ({ver_tag})（之後完全離線運作）")
                }
            } else {
                "檔案已下載但無法解析為有效 .mmdb 格式".into()
            };

            let mut st = state.lock().unwrap();
            if db_status.city_loaded {
                st.phase = DownloadPhase::Done;
                st.stage_label = "安裝完成".into();
                st.message = summary;
            } else {
                st.phase = DownloadPhase::Failed;
                st.stage_label = "載入失敗".into();
                st.message = summary;
            }
        });
    }
}

enum DownloadErr {
    Cancelled,
    Error(String),
}

fn cleanup_staged(staged: &[(PathBuf, PathBuf)]) {
    for (tmp, _) in staged {
        let _ = fs::remove_file(tmp);
    }
}

fn set_failed(state: &Arc<Mutex<GeoDownloadSnapshot>>, msg: String) {
    let mut st = state.lock().unwrap();
    st.phase = DownloadPhase::Failed;
    st.stage_label = "下載失敗".into();
    st.message = msg;
}

fn set_cancelled(state: &Arc<Mutex<GeoDownloadSnapshot>>) {
    let mut st = state.lock().unwrap();
    st.phase = DownloadPhase::Cancelled;
    st.stage_label = "已取消下載".into();
    st.message = "已取消下載，維持純離線模式。".into();
}

fn recent_year_months() -> Vec<String> {
    let now = Local::now();
    let mut y = now.year();
    let mut m = now.month() as i32;
    let mut out = Vec::with_capacity(4);
    for _ in 0..4 {
        out.push(format!("{y:04}-{m:02}"));
        m -= 1;
        if m <= 0 {
            m = 12;
            y -= 1;
        }
    }
    out
}

fn decompress_gz(src: &Path, dst: &Path, cancel: &Arc<AtomicBool>) -> Result<(), DownloadErr> {
    use crate::integrity::sha256_file;
    use sha2::{Digest, Sha256};

    let input = File::open(src).map_err(|e| DownloadErr::Error(e.to_string()))?;
    let mut decoder = GzDecoder::new(io::BufReader::new(input));
    let output = File::create(dst).map_err(|e| DownloadErr::Error(e.to_string()))?;
    let mut writer = io::BufWriter::new(output);
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err(DownloadErr::Cancelled);
        }
        let n = decoder
            .read(&mut buf)
            .map_err(|e| DownloadErr::Error(format!("gzip 解壓失敗（檔案可能不完整）：{e}")))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        hasher.update(&buf[..n]);
        writer
            .write_all(&buf[..n])
            .map_err(|e| DownloadErr::Error(e.to_string()))?;
    }
    // Require Trailer / CRC: flate2 GzDecoder::read returns Ok(0) only after a complete member.
    if total == 0 {
        return Err(DownloadErr::Error("gzip 內容為空".into()));
    }
    writer
        .flush()
        .map_err(|e| DownloadErr::Error(e.to_string()))?;
    drop(writer);

    let digest = hex::encode(hasher.finalize());
    let sidecar = PathBuf::from(format!("{}.sha256", dst.display()));
    let _ = fs::write(&sidecar, format!("{digest}\n"));
    // Cross-check by re-hashing the written file (catches incomplete flush / rename races).
    match sha256_file(dst) {
        Ok(h) if h == digest => Ok(()),
        Ok(_) => Err(DownloadErr::Error("寫入後 SHA-256 核對不一致".into())),
        Err(e) => Err(DownloadErr::Error(e)),
    }
}

#[cfg(windows)]
fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
fn winhttp_head_exists(host: &str, object_path: &str) -> Result<bool, String> {
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::Networking::WinHttp::{
        WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest, WinHttpQueryHeaders,
        WinHttpReceiveResponse, WinHttpSendRequest, WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
        WINHTTP_FLAG_SECURE, WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_STATUS_CODE,
    };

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

    let agent_w = to_wide("NetTrafiq/0.5 (Windows Offline GeoIP Updater)");
    let host_w = to_wide(host);
    let path_w = to_wide(object_path);
    let verb_w = to_wide("HEAD");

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
        return Err(format!("WinHttpOpen 失敗 (err={})", unsafe { GetLastError() }));
    }

    let connect = HInternet(unsafe { WinHttpConnect(session.0, host_w.as_ptr(), 443, 0) });
    if connect.0.is_null() {
        return Err(format!("無法連線至 {host} (err={})", unsafe { GetLastError() }));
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
        return Err(format!("WinHttpOpenRequest 失敗 (err={})", unsafe { GetLastError() }));
    }

    if unsafe { WinHttpSendRequest(request.0, std::ptr::null(), 0, std::ptr::null(), 0, 0, 0) } == 0
    {
        return Err(format!("連線失敗 (err={})", unsafe { GetLastError() }));
    }
    if unsafe { WinHttpReceiveResponse(request.0, std::ptr::null_mut()) } == 0 {
        return Err(format!("伺服器未回應 (err={})", unsafe { GetLastError() }));
    }

    let mut status_code: u32 = 0;
    let mut status_len = std::mem::size_of::<u32>() as u32;
    let ok = unsafe {
        WinHttpQueryHeaders(
            request.0,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            std::ptr::null(),
            (&mut status_code as *mut u32).cast::<c_void>(),
            &mut status_len,
            std::ptr::null_mut(),
        )
    };
    Ok(ok != 0 && status_code == 200)
}

#[cfg(not(windows))]
fn winhttp_head_exists(_host: &str, _object_path: &str) -> Result<bool, String> {
    Err("WinHTTP is only available on Windows".into())
}

#[cfg(windows)]
fn winhttp_download_https(
    host: &str,
    object_path: &str,
    out_path: &Path,
    state: &Arc<Mutex<GeoDownloadSnapshot>>,
    cancel: &Arc<AtomicBool>,
) -> Result<(), DownloadErr> {
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::Networking::WinHttp::{
        WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest, WinHttpQueryHeaders,
        WinHttpReadData, WinHttpReceiveResponse, WinHttpSendRequest,
        WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_FLAG_SECURE, WINHTTP_QUERY_CONTENT_LENGTH,
        WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_FLAG_NUMBER64, WINHTTP_QUERY_STATUS_CODE,
    };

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

    let agent_w = to_wide("NetTrafiq/0.5 (Windows Offline GeoIP Downloader)");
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
        return Err(DownloadErr::Error(format!(
            "WinHttpOpen 失敗 (err={})",
            unsafe { GetLastError() }
        )));
    }

    let connect = HInternet(unsafe { WinHttpConnect(session.0, host_w.as_ptr(), 443, 0) });
    if connect.0.is_null() {
        return Err(DownloadErr::Error(format!(
            "無法連線至 {host} (err={})",
            unsafe { GetLastError() }
        )));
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
        return Err(DownloadErr::Error(format!(
            "WinHttpOpenRequest 失敗 (err={})",
            unsafe { GetLastError() }
        )));
    }

    let sent = unsafe {
        WinHttpSendRequest(
            request.0,
            std::ptr::null(),
            0,
            std::ptr::null(),
            0,
            0,
            0,
        )
    };
    if sent == 0 {
        return Err(DownloadErr::Error(format!(
            "連線請求失敗，請檢查網路狀態 (err={})",
            unsafe { GetLastError() }
        )));
    }

    let received = unsafe { WinHttpReceiveResponse(request.0, std::ptr::null_mut()) };
    if received == 0 {
        return Err(DownloadErr::Error(format!(
            "伺服器未回應 (err={})",
            unsafe { GetLastError() }
        )));
    }

    let mut status_code: u32 = 0;
    let mut status_len = std::mem::size_of::<u32>() as u32;
    let ok_status = unsafe {
        WinHttpQueryHeaders(
            request.0,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            std::ptr::null(),
            (&mut status_code as *mut u32).cast::<c_void>(),
            &mut status_len,
            std::ptr::null_mut(),
        )
    };
    if ok_status == 0 || status_code != 200 {
        return Err(DownloadErr::Error(format!("HTTP 狀態碼 {status_code}")));
    }

    let mut content_len: u64 = 0;
    let mut cl_size = std::mem::size_of::<u64>() as u32;
    let ok_cl = unsafe {
        WinHttpQueryHeaders(
            request.0,
            WINHTTP_QUERY_CONTENT_LENGTH | WINHTTP_QUERY_FLAG_NUMBER64,
            std::ptr::null(),
            (&mut content_len as *mut u64).cast::<c_void>(),
            &mut cl_size,
            std::ptr::null_mut(),
        )
    };
    let total_opt = if ok_cl != 0 && content_len > 0 {
        Some(content_len)
    } else {
        None
    };
    {
        let mut st = state.lock().unwrap();
        st.total_bytes = total_opt;
    }

    let file = File::create(out_path).map_err(|e| DownloadErr::Error(e.to_string()))?;
    let mut writer = io::BufWriter::new(file);
    let mut buf = vec![0u8; 64 * 1024];
    let mut downloaded: u64 = 0;

    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err(DownloadErr::Cancelled);
        }
        let mut bytes_read: u32 = 0;
        let ok = unsafe {
            WinHttpReadData(
                request.0,
                buf.as_mut_ptr().cast::<c_void>(),
                buf.len() as u32,
                &mut bytes_read,
            )
        };
        if ok == 0 {
            return Err(DownloadErr::Error(format!(
                "讀取串流中斷 (err={})",
                unsafe { GetLastError() }
            )));
        }
        if bytes_read == 0 {
            break;
        }
        writer
            .write_all(&buf[..bytes_read as usize])
            .map_err(|e| DownloadErr::Error(e.to_string()))?;
        downloaded = downloaded.saturating_add(bytes_read as u64);
        if let Ok(mut st) = state.lock() {
            st.downloaded_bytes = downloaded;
        }
    }

    writer
        .flush()
        .map_err(|e| DownloadErr::Error(e.to_string()))?;
    Ok(())
}

#[cfg(not(windows))]
fn winhttp_download_https(
    _host: &str,
    _object_path: &str,
    _out_path: &Path,
    _state: &Arc<Mutex<GeoDownloadSnapshot>>,
    _cancel: &Arc<AtomicBool>,
) -> Result<(), DownloadErr> {
    Err(DownloadErr::Error("WinHTTP is only available on Windows".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_four_recent_year_months() {
        let list = recent_year_months();
        assert_eq!(list.len(), 4);
        for item in &list {
            assert_eq!(item.len(), 7);
            assert_eq!(&item[4..5], "-");
        }
    }

    #[test]
    fn default_geoip_settings_disable_auto_update() {
        let s = GeoIpSettings::default();
        assert!(!s.auto_update_geoip);
    }
}
