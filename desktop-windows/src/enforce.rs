//! Active Windows enforcement: always linked to Windows Defender Firewall + Win32 TCP kill.
//!
//! On Windows, Deny policies sync to `NetTrafiq_*` Defender rules whenever an elevated
//! process can write them. `NETTRAFIQ_ENFORCE=0` can force the link off for debugging.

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
    /// True when the active Windows Firewall profile reports State=ON.
    /// NetTrafiq_* rules do nothing while the OS firewall service/profile is off.
    #[serde(default)]
    pub windows_firewall_on: bool,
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
        // Windows default: always linked to Defender. Opt out only with ENFORCE=0/false/off.
        let env = std::env::var("NETTRAFIQ_ENFORCE")
            .or_else(|_| std::env::var("NETMON_ENFORCE"))
            .unwrap_or_default();
        let disabled = matches!(
            env.trim().to_ascii_lowercase().as_str(),
            "0" | "false" | "no" | "off"
        );
        Self {
            enabled: AtomicBool::new(!disabled),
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

    /// Sync Deny rules to Defender (ensure OS firewall on). Admin process only.
    pub fn set_enabled(&self, enable: bool, existing_rules: &[PolicyRule]) -> Result<EnforceSnapshot, String> {
        if !self.is_admin {
            return Err(
                "需以系統管理員身分執行才能同步或修改防火牆政策。請至「提升權限」重啟為管理員。"
                    .into(),
            );
        }
        if enable {
            // Re-enable link unless env forced it off (set_enabled(true) from UI sync).
            if !self.enabled.load(Ordering::Relaxed) {
                let env = std::env::var("NETTRAFIQ_ENFORCE")
                    .or_else(|_| std::env::var("NETMON_ENFORCE"))
                    .unwrap_or_default();
                let disabled = matches!(
                    env.trim().to_ascii_lowercase().as_str(),
                    "0" | "false" | "no" | "off"
                );
                if disabled {
                    return Err("Defender 連動已由 NETTRAFIQ_ENFORCE=0 關閉".into());
                }
                self.enabled.store(true, Ordering::SeqCst);
            }
            // Best-effort: still sync rules even if turning the profile on fails.
            let _ = ensure_windows_firewall_on();
            for r in existing_rules {
                let _ = self.sync_rule(r); // ignore per-rule errors; continue syncing
            }
        } else {
            self.enabled.store(false, Ordering::SeqCst);
            clear_all_nettrafiq_firewall_rules();
            self.rules.lock().unwrap().clear();
        }
        Ok(self.snapshot())
    }

    /// Sync one policy rule into Windows Defender Firewall as `NetTrafiq_*`.
    /// Requires an elevated (Administrator) process — no one-shot UAC from the UI path.
    pub fn sync_rule(&self, rule: &PolicyRule) -> Result<EnforceSnapshot, String> {
        if !self.is_admin {
            return Err(
                "需以系統管理員身分執行才能封鎖或修改防火牆政策。請至「提升權限」重啟為管理員。"
                    .into(),
            );
        }
        if !self.enabled.load(Ordering::Relaxed) {
            return Ok(self.snapshot());
        }
        let should_block = rule.enabled
            && !rule.is_expired()
            && rule.action.eq_ignore_ascii_case("deny");
        if should_block {
            apply_windows_firewall_block_rule_direct(rule)?;
            self.rules
                .lock()
                .unwrap()
                .insert(rule.id.clone(), rule.clone());
        } else {
            remove_windows_firewall_rule_direct(&rule.id);
            self.rules.lock().unwrap().remove(&rule.id);
        }
        Ok(self.snapshot())
    }

    pub fn drop_rule(&self, rule_id: &str) -> EnforceSnapshot {
        if self.enabled.load(Ordering::Relaxed) && self.is_admin {
            remove_windows_firewall_rule_direct(rule_id);
            self.rules.lock().unwrap().remove(rule_id);
        }
        self.snapshot()
    }

    pub fn snapshot(&self) -> EnforceSnapshot {
        let count = self.rules.lock().unwrap().len();
        let active = self.enabled.load(Ordering::Relaxed);
        let fw_on = windows_firewall_current_profile_on();
        if !active {
            let mut notes = vec![
                "Defender 連動已關閉（NETTRAFIQ_ENFORCE=0）".into(),
                "Deny 規則只存在本機政策庫，不會寫入 Windows 防火牆".into(),
            ];
            if !fw_on {
                notes.push("系統防火牆設定檔目前為關閉".into());
            }
            return EnforceSnapshot {
                backend: "record-only".into(),
                platform: "windows".into(),
                enforce_enabled: false,
                is_admin: self.is_admin,
                fail_open: true,
                applied_rules: 0,
                windows_firewall_on: fw_on,
                notes,
            };
        }
        let mut notes = vec![
            "已連動 Windows Defender Firewall（Deny → NetTrafiq_*）".into(),
            "封鎖粒度：應用程式路徑 + 遠端 IP/CIDR（非封包層 WFP callout）".into(),
            "結束程式後仍保留 NetTrafiq_* 規則；卸載或關閉連動時才清除；中斷連線（SetTcpEntry）僅 IPv4 TCP".into(),
        ];
        if !self.is_admin {
            notes.insert(
                0,
                "目前非管理員：僅可監看；封鎖／修改防火牆政策請至「提升權限」以管理員重啟".into(),
            );
        }
        if !fw_on {
            notes.insert(
                0,
                "警告：Windows 防火牆目前關閉，Defender 規則不會擋流量".into(),
            );
        }
        EnforceSnapshot {
            backend: "windows-firewall-active".into(),
            platform: "windows".into(),
            enforce_enabled: true,
            is_admin: self.is_admin,
            fail_open: false,
            applied_rules: count,
            windows_firewall_on: fw_on,
            notes,
        }
    }

    /// Replace in-memory applied map (after importing Deny from Defender).
    pub fn adopt_applied_rules(&self, rules: &[PolicyRule]) {
        let mut guard = self.rules.lock().unwrap();
        guard.clear();
        for r in rules {
            if r.enabled && !r.is_expired() && r.action.eq_ignore_ascii_case("deny") {
                guard.insert(r.id.clone(), r.clone());
            }
        }
    }
}

/// One logical `NetTrafiq_*` firewall rule (unique name), parsed from netsh.
#[derive(Debug, Clone)]
pub struct NetTrafiqFwRule {
    pub id: String,
    pub app_path: String,
    pub remote_cidr: String,
    pub direction: String,
}

/// Unique `NetTrafiq_*` rule names currently in Windows Firewall.
pub fn count_nettrafiq_firewall_rules() -> usize {
    list_nettrafiq_firewall_rules().len()
}

/// Parse `NetTrafiq_*` block rules from `netsh advfirewall firewall show rule name=all`.
pub fn list_nettrafiq_firewall_rules() -> Vec<NetTrafiqFwRule> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use std::process::Command;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let output = Command::new("netsh")
            .args(["advfirewall", "firewall", "show", "rule", "name=all", "verbose"])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        let Ok(out) = output else {
            return Vec::new();
        };
        let text = String::from_utf8_lossy(&out.stdout);
        parse_nettrafiq_firewall_dump(&text)
            .into_iter()
            .map(|(_, r)| r)
            .collect()
    }
    #[cfg(not(windows))]
    {
        Vec::new()
    }
}

fn parse_nettrafiq_firewall_dump(text: &str) -> Vec<(String, NetTrafiqFwRule)> {
    let mut out: Vec<(String, NetTrafiqFwRule)> = Vec::new();
    let mut name = String::new();
    let mut direction = String::new();
    let mut remote = String::new();
    let mut program = String::new();
    let mut action = String::new();

    let flush = |name: &mut String,
                 direction: &mut String,
                 remote: &mut String,
                 program: &mut String,
                 action: &mut String,
                 out: &mut Vec<(String, NetTrafiqFwRule)>| {
        if !name.starts_with("NetTrafiq_") {
            name.clear();
            direction.clear();
            remote.clear();
            program.clear();
            action.clear();
            return;
        }
        let action_l = action.to_ascii_lowercase();
        let is_block = action_l.contains("block")
            || action.contains("封鎖")
            || action.contains("阻止")
            || action.contains("遮断");
        if !is_block && !action.is_empty() {
            name.clear();
            direction.clear();
            remote.clear();
            program.clear();
            action.clear();
            return;
        }
        let id = name
            .strip_prefix("NetTrafiq_")
            .unwrap_or(name.as_str())
            .to_string();
        let dir_l = direction.to_ascii_lowercase();
        let dir = if dir_l.contains("in") || direction.contains("輸入") || direction.contains("入")
        {
            if dir_l.contains("out") || direction.contains("輸出") || direction.contains("出") {
                "both"
            } else {
                "in"
            }
        } else {
            "out"
        };
        let remote_cidr = {
            let r = remote.trim();
            if r.is_empty()
                || r.eq_ignore_ascii_case("any")
                || r.contains("任何")
                || r.contains("任意")
            {
                "*".to_string()
            } else {
                r.to_string()
            }
        };
        if let Some((_, existing)) = out.iter_mut().find(|(n, _)| n == name) {
            if (existing.direction == "out" && dir == "in")
                || (existing.direction == "in" && dir == "out")
            {
                existing.direction = "both".into();
            }
            if existing.app_path.is_empty() && !program.trim().is_empty() {
                existing.app_path = program.trim().to_string();
            }
            if existing.remote_cidr == "*" && remote_cidr != "*" {
                existing.remote_cidr = remote_cidr;
            }
        } else {
            out.push((
                name.clone(),
                NetTrafiqFwRule {
                    id,
                    app_path: program.trim().to_string(),
                    remote_cidr,
                    direction: dir.into(),
                },
            ));
        }
        name.clear();
        direction.clear();
        remote.clear();
        program.clear();
        action.clear();
    };

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some(idx) = trimmed.find(':') else {
            continue;
        };
        let (label, value) = trimmed.split_at(idx);
        let value = value.trim_start_matches(':').trim();
        let label_l = label.to_ascii_lowercase();

        if (label_l.contains("rule name") || label.contains("規則名稱") || label.contains("规则名称"))
            && !label_l.contains("grouping")
        {
            if !name.is_empty() {
                flush(
                    &mut name,
                    &mut direction,
                    &mut remote,
                    &mut program,
                    &mut action,
                    &mut out,
                );
            }
            name = value.to_string();
        } else if label_l.contains("direction") || label.contains("方向") {
            direction = value.to_string();
        } else if label_l.contains("remoteip")
            || label_l.contains("remote ip")
            || label.contains("遠端")
            || label.contains("远程")
        {
            remote = value.to_string();
        } else if label_l.contains("program") || label.contains("程式") || label.contains("程序")
        {
            // Avoid matching "Edge traversal" etc.
            if !label_l.contains("edge") {
                program = value.to_string();
            }
        } else if label_l.contains("action") || label.contains("動作") || label.contains("操作") {
            action = value.to_string();
        }
    }
    if !name.is_empty() {
        flush(
            &mut name,
            &mut direction,
            &mut remote,
            &mut program,
            &mut action,
            &mut out,
        );
    }
    out
}

/// Convert parsed FW rules into Deny [`PolicyRule`]s.
pub fn firewall_rules_to_policy(rules: &[NetTrafiqFwRule]) -> Vec<PolicyRule> {
    rules
        .iter()
        .map(|fw| {
            let process_name = std::path::Path::new(&fw.app_path)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_string();
            PolicyRule {
                id: fw.id.clone(),
                app_path: fw.app_path.clone(),
                process_name,
                remote_cidr: fw.remote_cidr.clone(),
                remote_domain: String::new(),
                direction: fw.direction.clone(),
                action: "deny".into(),
                ttl_sec: None,
                created_at: 0.0,
                expires_at: None,
                note: "imported-from-windows-firewall".into(),
                enabled: true,
            }
            .normalize()
        })
        .collect()
}

/// If unique `NetTrafiq_*` count ≠ active Deny count in policy, rebuild Deny from Defender.
/// Returns `Some(message)` when policy was rewritten.
pub fn reconcile_deny_policy_from_firewall(
    policy: &crate::policy::PolicyEngine,
    enforce: &WindowsWfpEnforceService,
) -> Option<String> {
    if !enforce.is_enabled() {
        return None;
    }
    let fw_rules = list_nettrafiq_firewall_rules();
    let fw_n = fw_rules.len();
    let deny = policy.active_deny_rules();
    let pol_n = deny.len();
    if fw_n == pol_n {
        // Counts match: still seed in-memory map from policy for UI snapshots.
        enforce.adopt_applied_rules(&deny);
        return None;
    }
    let imported = firewall_rules_to_policy(&fw_rules);
    policy.replace_deny_rules(imported.clone());
    enforce.adopt_applied_rules(&imported);
    Some(format!(
        "Defender NetTrafiq_* ({fw_n}) ≠ policy Deny ({pol_n}); imported firewall as source of truth"
    ))
}

/// True when the *current* network profile's Windows Firewall State is ON.
pub fn windows_firewall_current_profile_on() -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use std::process::Command;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let output = Command::new("netsh")
            .args(["advfirewall", "show", "currentprofile", "state"])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        let Ok(out) = output else {
            return false;
        };
        let text = String::from_utf8_lossy(&out.stdout);
        // Localized: "State ON" / "狀態 ON" / "狀態                                 開啟"
        for line in text.lines() {
            let lower = line.to_ascii_lowercase();
            if !(lower.contains("state") || line.contains("狀態") || line.contains("状态")) {
                continue;
            }
            if lower.contains("on")
                || line.contains("開啟")
                || line.contains("打开")
                || line.contains("開")
            {
                // Avoid matching "off" / "關閉"
                if lower.contains("off") || line.contains("關閉") || line.contains("关闭") {
                    return false;
                }
                return true;
            }
            if lower.contains("off") || line.contains("關閉") || line.contains("关闭") {
                return false;
            }
        }
        false
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Turn on Windows Firewall for all profiles (required for NetTrafiq_* rules to filter).
pub(crate) fn ensure_windows_firewall_on() -> Result<(), String> {
    if windows_firewall_current_profile_on() {
        return Ok(());
    }
    run_netsh_hidden(&[
        "advfirewall".into(),
        "set".into(),
        "allprofiles".into(),
        "state".into(),
        "on".into(),
    ])
    .map_err(|e| format!("無法開啟 Windows 防火牆（NetTrafiq 規則否則不會生效）：{e}"))?;
    if !windows_firewall_current_profile_on() {
        return Err(
            "已嘗試開啟 Windows 防火牆，但目前設定檔仍顯示關閉；請至「Windows 安全性 → 防火牆」手動開啟"
                .into(),
        );
    }
    Ok(())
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

    let cidr = rule.remote_cidr.trim();
    let has_specific_ip =
        !cidr.is_empty() && cidr != "*" && cidr != "0.0.0.0/0" && cidr != "::/0";

    // Block only the explicit program path (no product-directory expansion).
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
        let prog = rule.app_path.trim();
        if !prog.is_empty() {
            // netsh parses program= value; quote when the path contains spaces.
            if prog.contains(' ') {
                args.push(format!("program=\"{prog}\""));
            } else {
                args.push(format!("program={prog}"));
            }
        }
        if has_specific_ip {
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

#[cfg(test)]
mod reconcile_tests {
    use super::parse_nettrafiq_firewall_dump;

    #[test]
    fn parses_english_nettrafiq_block_rules() {
        let dump = r#"
Rule Name:                            NetTrafiq_abc123
----------------------------------------------------------------------
Enabled:                              Yes
Direction:                            Out
RemoteIP:                             Any
Program:                              C:\Apps\foo.exe
Action:                               Block

Rule Name:                            OtherRule
----------------------------------------------------------------------
Direction:                            Out
Action:                               Allow
"#;
        let rules = parse_nettrafiq_firewall_dump(dump);
        assert_eq!(rules.len(), 1);
        let (_, r) = &rules[0];
        assert_eq!(r.id, "abc123");
        assert_eq!(r.app_path, r"C:\Apps\foo.exe");
        assert_eq!(r.remote_cidr, "*");
        assert_eq!(r.direction, "out");
    }
}

