//! Active Windows enforcement: Windows Defender Firewall blocking + Win32 TCP kill + process terminate.
//!
//! By default starts in safe record-only mode unless `NETTRAFIQ_ENFORCE=1` (or user enables active
//! blocking in the UI while running elevated as Administrator).

use crate::policy::PolicyRule;
use serde::Serialize;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

#[derive(Debug, Clone, Serialize)]
pub struct EnforceSnapshot {
    pub backend: String,
    pub platform: String,
    pub enforce_enabled: bool,
    pub is_admin: bool,
    pub fail_open: bool,
    pub applied_rules: usize,
    pub notes: Vec<String>,
}

pub struct WindowsWfpEnforceService {
    enabled: AtomicBool,
    is_admin: bool,
    rules: Mutex<HashMap<String, PolicyRule>>,
}

impl WindowsWfpEnforceService {
    pub fn from_env() -> Self {
        let admin = is_running_as_admin();
        let env_enabled = matches!(
            std::env::var("NETTRAFIQ_ENFORCE")
                .or_else(|_| std::env::var("NETMON_ENFORCE"))
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase()
                .as_str(),
            "1" | "true" | "yes" | "on"
        );
        Self {
            enabled: AtomicBool::new(env_enabled && admin),
            is_admin: admin,
            rules: Mutex::new(HashMap::new()),
        }
    }

    pub fn is_admin(&self) -> bool {
        self.is_admin
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    /// Toggle active Windows Defender Firewall enforcement.
    /// Non-admin UI can enable via one-shot UAC helper (no full-app restart required).
    pub fn set_enabled(&self, enable: bool, existing_rules: &[PolicyRule]) -> Result<EnforceSnapshot, String> {
        if enable {
            if self.is_admin {
                self.enabled.store(true, Ordering::SeqCst);
                for r in existing_rules {
                    let _ = self.sync_rule(r);
                }
            } else {
                crate::elevate::run_elevated(crate::elevate::ElevateCommand::SyncDenyRules {
                    rules: existing_rules.to_vec(),
                })?;
                self.enabled.store(true, Ordering::SeqCst);
                let mut guard = self.rules.lock().unwrap();
                guard.clear();
                for r in existing_rules {
                    if r.enabled && !r.is_expired() && r.action.eq_ignore_ascii_case("deny") {
                        guard.insert(r.id.clone(), r.clone());
                    }
                }
            }
        } else {
            self.enabled.store(false, Ordering::SeqCst);
            if self.is_admin {
                clear_all_nettrafiq_firewall_rules();
            } else {
                let _ = crate::elevate::run_elevated(
                    crate::elevate::ElevateCommand::ClearAllFirewallRules,
                );
            }
            self.rules.lock().unwrap().clear();
        }
        Ok(self.snapshot())
    }

    pub fn sync_rule(&self, rule: &PolicyRule) -> EnforceSnapshot {
        if !self.enabled.load(Ordering::Relaxed) {
            return self.snapshot();
        }
        let should_block = rule.enabled
            && !rule.is_expired()
            && rule.action.eq_ignore_ascii_case("deny");
        if self.is_admin {
            let mut guard = self.rules.lock().unwrap();
            if should_block {
                if apply_windows_firewall_block_rule_direct(rule).is_ok() {
                    guard.insert(rule.id.clone(), rule.clone());
                }
            } else {
                remove_windows_firewall_rule_direct(&rule.id);
                guard.remove(&rule.id);
            }
        } else if should_block {
            if crate::elevate::run_elevated(crate::elevate::ElevateCommand::ApplyFirewallRule {
                rule: rule.clone(),
            })
            .is_ok()
            {
                self.rules.lock().unwrap().insert(rule.id.clone(), rule.clone());
            }
        } else {
            let _ = crate::elevate::run_elevated(crate::elevate::ElevateCommand::RemoveFirewallRule {
                rule_id: rule.id.clone(),
            });
            self.rules.lock().unwrap().remove(&rule.id);
        }
        self.snapshot()
    }

    pub fn drop_rule(&self, rule_id: &str) -> EnforceSnapshot {
        if self.enabled.load(Ordering::Relaxed) {
            if self.is_admin {
                remove_windows_firewall_rule_direct(rule_id);
            } else {
                let _ = crate::elevate::run_elevated(
                    crate::elevate::ElevateCommand::RemoveFirewallRule {
                        rule_id: rule_id.to_string(),
                    },
                );
            }
            self.rules.lock().unwrap().remove(rule_id);
        }
        self.snapshot()
    }

    pub fn snapshot(&self) -> EnforceSnapshot {
        let count = self.rules.lock().unwrap().len();
        let active = self.enabled.load(Ordering::Relaxed);
        if !active {
            let note = if self.is_admin {
                "目前已具備管理員權限，可隨時於「防火牆政策」啟用主動封鎖".into()
            } else {
                "目前為唯讀監控模式；啟用封鎖或中斷 TCP 時會透過 UAC 提權幫手執行（無需整支程式重啟）".into()
            };
            return EnforceSnapshot {
                backend: "record-only".into(),
                platform: "windows".into(),
                enforce_enabled: false,
                is_admin: self.is_admin,
                fail_open: true,
                applied_rules: 0,
                notes: vec![
                    note,
                    "封鎖粒度：應用程式路徑 + 遠端 IP/CIDR；SetTcpEntry 僅支援 IPv4 TCP".into(),
                ],
            };
        }
        EnforceSnapshot {
            backend: "windows-firewall-active".into(),
            platform: "windows".into(),
            enforce_enabled: true,
            is_admin: self.is_admin,
            fail_open: false,
            applied_rules: count,
            notes: vec![
                "已啟用 Windows Defender Firewall 主動封鎖（Deny → NetTrafiq_* 規則）".into(),
                "封鎖粒度：應用程式路徑 + 遠端 IP/CIDR（非封包層 WFP callout）".into(),
                "中斷連線：SetTcpEntry 僅涵蓋 IPv4 TCP；結束或停用時會清除 NetTrafiq_* 規則".into(),
            ],
        }
    }
}

fn fw_rule_name(rule_id: &str) -> String {
    let clean: String = rule_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .take(40)
        .collect();
    format!("NetTrafiq_{clean}")
}

#[cfg(windows)]
fn run_netsh_hidden(args: &[String]) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let output = Command::new("netsh")
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("無法執行 netsh：{e}"))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(format!("netsh 失敗 (code={:?})", output.status.code()))
    }
}

#[cfg(not(windows))]
fn run_netsh_hidden(_args: &[String]) -> Result<(), String> {
    Err("Windows Firewall is only available on Windows".into())
}

pub(crate) fn apply_windows_firewall_block_rule_direct(rule: &PolicyRule) -> Result<(), String> {
    let name = fw_rule_name(&rule.id);
    // Remove previous definition of same ID first to stay idempotent
    remove_windows_firewall_rule_direct(&rule.id);

    let dirs: Vec<&str> = match rule.direction.to_ascii_lowercase().as_str() {
        "in" => vec!["in"],
        "both" => vec!["out", "in"],
        _ => vec!["out"],
    };

    for dir in dirs {
        let mut args = vec![
            "advfirewall".into(),
            "firewall".into(),
            "add".into(),
            "rule".into(),
            format!("name={name}"),
            format!("dir={dir}"),
            "action=block".into(),
            "enable=yes".into(),
            "profile=any".into(),
        ];
        if !rule.app_path.trim().is_empty() && std::path::Path::new(rule.app_path.trim()).is_file() {
            args.push(format!("program={}", rule.app_path.trim()));
        }
        let cidr = rule.remote_cidr.trim();
        if !cidr.is_empty() && cidr != "*" && cidr != "0.0.0.0/0" && cidr != "::/0" {
            args.push(format!("remoteip={cidr}"));
        }
        run_netsh_hidden(&args)?;
    }
    Ok(())
}

pub(crate) fn remove_windows_firewall_rule_direct(rule_id: &str) {
    let name = fw_rule_name(rule_id);
    let args = vec![
        "advfirewall".into(),
        "firewall".into(),
        "delete".into(),
        "rule".into(),
        format!("name={name}"),
    ];
    let _ = run_netsh_hidden(&args);
}

/// Best-effort wipe of all `NetTrafiq_*` Windows Firewall rules (by name prefix via netsh).
pub(crate) fn clear_all_nettrafiq_firewall_rules() {
    // netsh cannot delete-by-prefix in one shot; dump names then delete.
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use std::process::Command;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let output = Command::new("netsh")
            .args(["advfirewall", "firewall", "show", "rule", "name=all"])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        if let Ok(out) = output {
            let text = String::from_utf8_lossy(&out.stdout);
            let mut names: Vec<String> = Vec::new();
            for line in text.lines() {
                let trimmed = line.trim();
                if let Some(rest) = trimmed.strip_prefix("Rule Name:") {
                    let name = rest.trim();
                    if name.starts_with("NetTrafiq_") {
                        names.push(name.to_string());
                    }
                }
                // Localized Windows may use "規則名稱:" etc. — also match English fallback above.
                if let Some(idx) = trimmed.find(':') {
                    let (label, value) = trimmed.split_at(idx);
                    let value = value.trim_start_matches(':').trim();
                    if value.starts_with("NetTrafiq_")
                        && (label.contains("Name") || label.contains("名稱") || label.contains("名"))
                    {
                        if !names.iter().any(|n| n == value) {
                            names.push(value.to_string());
                        }
                    }
                }
            }
            for name in names {
                let _ = run_netsh_hidden(&[
                    "advfirewall".into(),
                    "firewall".into(),
                    "delete".into(),
                    "rule".into(),
                    format!("name={name}"),
                ]);
            }
        }
    }
}

/// Check whether the current Windows process token has Administrator elevation.
#[cfg(windows)]
pub fn is_running_as_admin() -> bool {
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elev = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut ret_len: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            (&mut elev as *mut TOKEN_ELEVATION).cast::<c_void>(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        CloseHandle(token);
        ok != 0 && elev.TokenIsElevated != 0
    }
}

#[cfg(not(windows))]
pub fn is_running_as_admin() -> bool {
    false
}

/// Trigger standard Windows UAC prompt to relaunch NetTrafiq with Administrator privileges.
#[cfg(windows)]
pub fn relaunch_as_admin() -> Result<(), String> {
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    let exe = std::env::current_exe().map_err(|e| format!("無法取得執行檔路徑：{e}"))?;
    let exe_str = exe.to_string_lossy();
    let verb_w: Vec<u16> = "runas\0".encode_utf16().collect();
    let exe_w: Vec<u16> = exe_str.encode_utf16().chain(std::iter::once(0)).collect();
    let params_w: Vec<u16> = "--elevated-relaunch\0".encode_utf16().collect();

    let res = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb_w.as_ptr(),
            exe_w.as_ptr(),
            params_w.as_ptr(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    if (res as isize) > 32 {
        Ok(())
    } else {
        Err("已取消 UAC 提權或無法啟動管理員實例".into())
    }
}

#[cfg(not(windows))]
pub fn relaunch_as_admin() -> Result<(), String> {
    Err("UAC elevation is only available on Windows".into())
}

/// Immediately terminate an active IPv4 TCP connection (elevates via UAC helper when needed).
pub fn kill_tcp_connection(
    local_addr: &str,
    local_port: Option<u16>,
    remote_addr: &str,
    remote_port: Option<u16>,
) -> Result<(), String> {
    if is_running_as_admin() {
        kill_tcp_connection_direct(local_addr, local_port, remote_addr, remote_port)
    } else {
        crate::elevate::run_elevated(crate::elevate::ElevateCommand::KillTcp {
            local_addr: local_addr.to_string(),
            local_port,
            remote_addr: remote_addr.to_string(),
            remote_port,
        })
        .map(|_| ())
    }
}

#[cfg(windows)]
pub(crate) fn kill_tcp_connection_direct(
    local_addr: &str,
    local_port: Option<u16>,
    remote_addr: &str,
    remote_port: Option<u16>,
) -> Result<(), String> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        SetTcpEntry, MIB_TCPROW_LH, MIB_TCPROW_LH_0, MIB_TCP_STATE_DELETE_TCB,
    };

    let (Some(lp), Some(rp)) = (local_port, remote_port) else {
        return Err("此連線缺少埠口資訊，無法中斷".into());
    };
    let Ok(l_ip) = local_addr.trim().parse::<Ipv4Addr>() else {
        return Err("Win32 SetTcpEntry 目前僅支援中斷 IPv4 TCP 連線（建議改用防火牆封鎖）".into());
    };
    let Ok(r_ip) = remote_addr.trim().parse::<Ipv4Addr>() else {
        return Err("Win32 SetTcpEntry 目前僅支援中斷 IPv4 TCP 連線（建議改用防火牆封鎖）".into());
    };

    let row = MIB_TCPROW_LH {
        Anonymous: MIB_TCPROW_LH_0 {
            State: MIB_TCP_STATE_DELETE_TCB,
        },
        dwLocalAddr: u32::from_ne_bytes(l_ip.octets()),
        dwLocalPort: u32::from(lp.to_be()),
        dwRemoteAddr: u32::from_ne_bytes(r_ip.octets()),
        dwRemotePort: u32::from(rp.to_be()),
    };

    let status = unsafe { SetTcpEntry(&row) };
    if status == 0 {
        Ok(())
    } else if status == 5 {
        Err("權限不足 (ACCESS_DENIED)".into())
    } else if status == 317 || status == 87 {
        Err("找不到該 TCP 連線（可能已結束或為非 ESTABLISHED 狀態）".into())
    } else {
        Err(format!("SetTcpEntry 失敗 (Win32 error={status})"))
    }
}

#[cfg(not(windows))]
pub(crate) fn kill_tcp_connection_direct(
    _local_addr: &str,
    _local_port: Option<u16>,
    _remote_addr: &str,
    _remote_port: Option<u16>,
) -> Result<(), String> {
    Err("SetTcpEntry is only available on Windows".into())
}

/// Terminate a target process by PID (elevates via UAC helper when needed).
pub fn terminate_process(pid: u32) -> Result<(), String> {
    if is_running_as_admin() {
        terminate_process_direct(pid)
    } else {
        crate::elevate::run_elevated(crate::elevate::ElevateCommand::TerminateProcess { pid })
            .map(|_| ())
    }
}

#[cfg(windows)]
pub(crate) fn terminate_process_direct(pid: u32) -> Result<(), String> {
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError};
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcessId, OpenProcess, TerminateProcess, PROCESS_TERMINATE,
    };

    if pid == 0 || pid == 4 {
        return Err("為保護作業系統穩定，禁止終止系統核心程序 (PID 0/4)".into());
    }
    if pid == unsafe { GetCurrentProcessId() } {
        return Err("無法從此處終止 NetTrafiq 本身".into());
    }

    unsafe {
        let handle = OpenProcess(PROCESS_TERMINATE, 0, pid);
        if handle.is_null() {
            let err = GetLastError();
            return if err == 5 {
                Err(format!("權限不足，無法終止 PID {pid}"))
            } else {
                Err(format!("無法開啟程序 PID {pid} (err={err})"))
            };
        }
        let ok = TerminateProcess(handle, 1);
        let err = GetLastError();
        CloseHandle(handle);
        if ok != 0 {
            Ok(())
        } else {
            Err(format!("終止程序 PID {pid} 失敗 (err={err})"))
        }
    }
}

#[cfg(not(windows))]
pub(crate) fn terminate_process_direct(_pid: u32) -> Result<(), String> {
    Err("TerminateProcess is only available on Windows".into())
}
