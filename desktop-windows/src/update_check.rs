//! Opt-in GitHub Releases update check (Windows WinHTTP).
//!
//! Default: no outbound calls. Manual / reminder checks only notify the user and
//! offer to open the Release page — never auto-download or replace the exe.

use crate::api::APP_VERSION;
use serde::Deserialize;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

pub const GITHUB_OWNER_REPO: &str = "Symbol1001/NetTrafiq";
pub const RELEASES_LATEST_PAGE: &str = "https://github.com/Symbol1001/NetTrafiq/releases/latest";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdatePhase {
    Idle,
    Checking,
    Available,
    UpToDate,
    Failed,
}

#[derive(Debug, Clone)]
pub struct UpdateSnapshot {
    pub phase: UpdatePhase,
    pub current: String,
    pub latest: String,
    pub html_url: String,
    pub message: String,
}

impl Default for UpdateSnapshot {
    fn default() -> Self {
        Self {
            phase: UpdatePhase::Idle,
            current: APP_VERSION.to_string(),
            latest: String::new(),
            html_url: RELEASES_LATEST_PAGE.to_string(),
            message: String::new(),
        }
    }
}

#[derive(Debug, Deserialize)]
struct GithubRelease {
    tag_name: String,
    html_url: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
}

/// Background-capable update checker (thread-safe snapshot).
pub struct UpdateCheckTask {
    state: Arc<Mutex<UpdateSnapshot>>,
}

impl UpdateCheckTask {
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(UpdateSnapshot::default())),
        }
    }

    pub fn snapshot(&self) -> UpdateSnapshot {
        self.state.lock().unwrap().clone()
    }

    pub fn is_running(&self) -> bool {
        self.snapshot().phase == UpdatePhase::Checking
    }

    pub fn reset(&self) {
        let mut g = self.state.lock().unwrap();
        if g.phase != UpdatePhase::Checking {
            *g = UpdateSnapshot::default();
        }
    }

    pub fn start(&self) {
        {
            let mut g = self.state.lock().unwrap();
            if g.phase == UpdatePhase::Checking {
                return;
            }
            *g = UpdateSnapshot {
                phase: UpdatePhase::Checking,
                current: APP_VERSION.to_string(),
                latest: String::new(),
                html_url: RELEASES_LATEST_PAGE.to_string(),
                message: String::new(),
            };
        }
        let state = Arc::clone(&self.state);
        thread::spawn(move || {
            let result = fetch_latest_release();
            let mut g = state.lock().unwrap();
            match result {
                Ok(rel) => {
                    let latest = normalize_tag(&rel.tag_name);
                    let current = APP_VERSION.to_string();
                    if is_newer(&latest, &current) {
                        g.phase = UpdatePhase::Available;
                        g.latest = latest;
                        g.html_url = if rel.html_url.is_empty() {
                            RELEASES_LATEST_PAGE.to_string()
                        } else {
                            rel.html_url
                        };
                        g.message = format!("v{current} → v{}", g.latest);
                    } else {
                        g.phase = UpdatePhase::UpToDate;
                        g.latest = latest;
                        g.html_url = if rel.html_url.is_empty() {
                            RELEASES_LATEST_PAGE.to_string()
                        } else {
                            rel.html_url
                        };
                        g.message = format!("v{current}");
                    }
                }
                Err(err) => {
                    g.phase = UpdatePhase::Failed;
                    g.message = err;
                    g.html_url = RELEASES_LATEST_PAGE.to_string();
                }
            }
        });
    }
}

fn normalize_tag(tag: &str) -> String {
    tag.trim()
        .trim_start_matches(['v', 'V'])
        .trim()
        .to_string()
}

/// True when `latest` is strictly newer than `current` (numeric dotted segments).
pub fn is_newer(latest: &str, current: &str) -> bool {
    let a = version_parts(latest);
    let b = version_parts(current);
    let n = a.len().max(b.len());
    for i in 0..n {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        if x != y {
            return x > y;
        }
    }
    false
}

fn version_parts(v: &str) -> Vec<u64> {
    normalize_tag(v)
        .split(['.', '-', '+', '_'])
        .filter_map(|p| {
            let digits: String = p.chars().take_while(|c| c.is_ascii_digit()).collect();
            if digits.is_empty() {
                None
            } else {
                digits.parse().ok()
            }
        })
        .collect()
}

fn fetch_latest_release() -> Result<GithubRelease, String> {
    let path = format!("/repos/{GITHUB_OWNER_REPO}/releases/latest");
    let body = winhttp_get_github_json("api.github.com", &path)?;
    let rel: GithubRelease =
        serde_json::from_str(&body).map_err(|e| format!("無法解析 GitHub 回應: {e}"))?;
    if rel.draft {
        return Err("最新 Release 仍為 draft".into());
    }
    if rel.prerelease {
        // Prefer stable: treat prerelease-as-latest as "no stable update" by
        // comparing anyway; callers still see UpToDate if not newer.
    }
    if normalize_tag(&rel.tag_name).is_empty() {
        return Err("Release 缺少 tag_name".into());
    }
    Ok(rel)
}

pub fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Reminder interval when opt-in auto check is enabled (7 days).
pub const UPDATE_REMINDER_SECS: u64 = 7 * 86_400;

#[cfg(windows)]
fn winhttp_get_github_json(host: &str, object_path: &str) -> Result<String, String> {
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::Networking::WinHttp::{
        WinHttpAddRequestHeaders, WinHttpCloseHandle, WinHttpConnect, WinHttpOpen,
        WinHttpOpenRequest, WinHttpQueryHeaders, WinHttpReadData, WinHttpReceiveResponse,
        WinHttpSendRequest, WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_ADDREQ_FLAG_ADD,
        WINHTTP_FLAG_SECURE, WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_STATUS_CODE,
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

    let agent = format!("NetTrafiq/{APP_VERSION} (Windows Update Check)");
    let agent_w = to_wide(&agent);
    let host_w = to_wide(host);
    let path_w = to_wide(object_path);
    let verb_w = to_wide("GET");
    let headers_w = to_wide("Accept: application/vnd.github+json\r\n");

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
    let _ = unsafe {
        WinHttpAddRequestHeaders(
            request.0,
            headers_w.as_ptr(),
            u32::MAX, // -1 => null-terminated
            WINHTTP_ADDREQ_FLAG_ADD,
        )
    };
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
    let mut buf = [0u8; 16 * 1024];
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
        if out.len() > 2 * 1024 * 1024 {
            break;
        }
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

#[cfg(not(windows))]
fn winhttp_get_github_json(_host: &str, _object_path: &str) -> Result<String, String> {
    Err("Update check is only available on Windows".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn newer_versions() {
        assert!(is_newer("0.6.2", "0.6.1"));
        assert!(is_newer("v0.7.0", "0.6.9"));
        assert!(!is_newer("0.6.1", "0.6.1"));
        assert!(!is_newer("0.6.0", "0.6.1"));
        assert!(is_newer("1.0.0", "0.9.9"));
    }

    #[test]
    fn normalize_strips_v() {
        assert_eq!(normalize_tag("v0.6.2"), "0.6.2");
        assert_eq!(normalize_tag("V1.2.3"), "1.2.3");
    }
}
