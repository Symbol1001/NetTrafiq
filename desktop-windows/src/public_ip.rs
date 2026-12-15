//! Opt-in Public IP lookup (never probed at startup).
//! Uses WinHTTP against a plain-text HTTPS endpoint.

use std::sync::{Arc, Mutex};
use std::thread;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicIpPhase {
    Idle,
    Checking,
    Ready,
    Failed,
}

#[derive(Debug, Clone)]
pub struct PublicIpSnapshot {
    pub phase: PublicIpPhase,
    /// Display value: "-" until a successful probe.
    pub ip: String,
    pub message: String,
}

impl Default for PublicIpSnapshot {
    fn default() -> Self {
        Self {
            phase: PublicIpPhase::Idle,
            ip: "-".into(),
            message: String::new(),
        }
    }
}

pub struct PublicIpTask {
    state: Arc<Mutex<PublicIpSnapshot>>,
}

impl PublicIpTask {
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(PublicIpSnapshot::default())),
        }
    }

    pub fn snapshot(&self) -> PublicIpSnapshot {
        self.state.lock().unwrap().clone()
    }

    pub fn is_checking(&self) -> bool {
        self.snapshot().phase == PublicIpPhase::Checking
    }

    pub fn start(&self) {
        {
            let mut g = self.state.lock().unwrap();
            if g.phase == PublicIpPhase::Checking {
                return;
            }
            g.phase = PublicIpPhase::Checking;
            g.message.clear();
        }
        let state = Arc::clone(&self.state);
        thread::spawn(move || {
            let result = fetch_public_ip();
            let mut g = state.lock().unwrap();
            match result {
                Ok(ip) => {
                    g.phase = PublicIpPhase::Ready;
                    g.ip = ip;
                    g.message.clear();
                }
                Err(err) => {
                    g.phase = PublicIpPhase::Failed;
                    // Keep previous IP if any; otherwise stay "-".
                    if g.ip.is_empty() {
                        g.ip = "-".into();
                    }
                    g.message = err;
                }
            }
        });
    }
}

fn fetch_public_ip() -> Result<String, String> {
    // Small plain-text providers; try a couple if the first fails.
    const CANDIDATES: &[(&str, &str)] = &[
        ("api.ipify.org", "/"),
        ("icanhazip.com", "/"),
        ("ifconfig.me", "/ip"),
    ];
    let mut last_err = String::from("無法取得 Public IP");
    for (host, path) in CANDIDATES {
        match winhttp_get_text(host, path) {
            Ok(body) => {
                let ip = body.trim().trim_matches(|c: char| c.is_whitespace() || c == '\0');
                if is_plausible_ip(ip) {
                    return Ok(ip.to_string());
                }
                last_err = format!("回應不是有效 IP（{host}）");
            }
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

fn is_plausible_ip(s: &str) -> bool {
    if s.is_empty() || s.len() > 45 {
        return false;
    }
    // Accept IPv4 dotted or IPv6 hex/colon forms without full parsing.
    let ok_chars = s
        .chars()
        .all(|c| c.is_ascii_hexdigit() || c == '.' || c == ':');
    ok_chars && (s.contains('.') || s.contains(':'))
}

#[cfg(windows)]
fn winhttp_get_text(host: &str, object_path: &str) -> Result<String, String> {
    use crate::api::APP_VERSION;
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

    let agent = format!("NetTrafiq/{APP_VERSION} (Public IP Probe)");
    let agent_w = to_wide(&agent);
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
    let mut buf = [0u8; 1024];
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
        if out.len() > 512 {
            break;
        }
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

#[cfg(not(windows))]
fn winhttp_get_text(_host: &str, _object_path: &str) -> Result<String, String> {
    Err("Public IP probe is only available on Windows".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_ipv4_and_ipv6_shapes() {
        assert!(is_plausible_ip("203.0.113.10"));
        assert!(is_plausible_ip("2001:db8::1"));
        assert!(!is_plausible_ip(""));
        assert!(!is_plausible_ip("not an ip"));
    }
}
