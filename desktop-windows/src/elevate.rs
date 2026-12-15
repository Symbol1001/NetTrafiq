//! Short-lived UAC elevation helper for privileged firewall / TCP actions.
//!
//! The main UI stays at medium integrity. Privileged ops launch the same exe with
//! `--elevate-helper --cmd-file <path>` via `ShellExecuteW(runas)`, wait for a
//! sibling `.result.json`, then return. Named-pipe style long-lived helpers can
//! reuse the same command schema later.

use crate::policy::PolicyRule;
use crate::storage::app_data_dir;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ElevateCommand {
    KillTcp {
        local_addr: String,
        local_port: Option<u16>,
        remote_addr: String,
        remote_port: Option<u16>,
    },
    TerminateProcess {
        pid: u32,
    },
    ApplyFirewallRule {
        rule: PolicyRule,
    },
    RemoveFirewallRule {
        rule_id: String,
    },
    ClearAllFirewallRules,
    SyncDenyRules {
        rules: Vec<PolicyRule>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ElevateResult {
    pub ok: bool,
    pub message: String,
}

fn elevate_dir() -> PathBuf {
    let dir = app_data_dir().join("elevate");
    let _ = fs::create_dir_all(&dir);
    dir
}

/// Run as the elevated helper process: read command file, execute, write result, exit.
pub fn run_elevate_helper(cmd_file: &str) -> i32 {
    let cmd_path = PathBuf::from(cmd_file);
    let result_path = cmd_path.with_extension("result.json");
    let body = match fs::read_to_string(&cmd_path) {
        Ok(s) => s,
        Err(e) => {
            let _ = fs::write(
                &result_path,
                serde_json::to_string(&ElevateResult {
                    ok: false,
                    message: format!("read cmd failed: {e}"),
                })
                .unwrap_or_default(),
            );
            return 1;
        }
    };
    let cmd: ElevateCommand = match serde_json::from_str(&body) {
        Ok(c) => c,
        Err(e) => {
            let _ = fs::write(
                &result_path,
                serde_json::to_string(&ElevateResult {
                    ok: false,
                    message: format!("parse cmd failed: {e}"),
                })
                .unwrap_or_default(),
            );
            return 1;
        }
    };

    let result = match execute_command(cmd) {
        Ok(msg) => ElevateResult {
            ok: true,
            message: msg,
        },
        Err(e) => ElevateResult {
            ok: false,
            message: e,
        },
    };
    let _ = fs::write(
        &result_path,
        serde_json::to_string_pretty(&result).unwrap_or_else(|_| {
            r#"{"ok":false,"message":"serialize failed"}"#.into()
        }),
    );
    if result.ok {
        0
    } else {
        1
    }
}

fn execute_command(cmd: ElevateCommand) -> Result<String, String> {
    match cmd {
        ElevateCommand::KillTcp {
            local_addr,
            local_port,
            remote_addr,
            remote_port,
        } => {
            crate::enforce::kill_tcp_connection_direct(
                &local_addr,
                local_port,
                &remote_addr,
                remote_port,
            )?;
            Ok("TCP connection terminated".into())
        }
        ElevateCommand::TerminateProcess { pid } => {
            crate::enforce::terminate_process_direct(pid)?;
            Ok(format!("process {pid} terminated"))
        }
        ElevateCommand::ApplyFirewallRule { rule } => {
            crate::enforce::apply_windows_firewall_block_rule_direct(&rule)?;
            Ok(format!("firewall rule applied: {}", rule.id))
        }
        ElevateCommand::RemoveFirewallRule { rule_id } => {
            crate::enforce::remove_windows_firewall_rule_direct(&rule_id);
            Ok(format!("firewall rule removed: {rule_id}"))
        }
        ElevateCommand::ClearAllFirewallRules => {
            crate::enforce::clear_all_nettrafiq_firewall_rules();
            Ok("all NetTrafiq_* firewall rules cleared".into())
        }
        ElevateCommand::SyncDenyRules { rules } => {
            // Best-effort: still write rules if turning the profile on fails.
            let fw = crate::enforce::ensure_windows_firewall_on();
            crate::enforce::clear_all_nettrafiq_firewall_rules();
            let mut n = 0usize;
            for r in rules {
                if r.enabled && !r.is_expired() && r.action.eq_ignore_ascii_case("deny") {
                    crate::enforce::apply_windows_firewall_block_rule_direct(&r)?;
                    n += 1;
                }
            }
            match fw {
                Ok(()) => Ok(format!("synced {n} deny rule(s); Windows Firewall on")),
                Err(e) => Ok(format!("synced {n} deny rule(s); firewall warn: {e}")),
            }
        }
    }
}

/// Launch elevated helper for one command (shows UAC). Works from non-admin UI.
pub fn run_elevated(cmd: ElevateCommand) -> Result<String, String> {
    if crate::enforce::is_running_as_admin() {
        return execute_command(cmd);
    }

    let id = uuid::Uuid::new_v4().simple().to_string();
    let cmd_path = elevate_dir().join(format!("{id}.cmd.json"));
    let result_path = cmd_path.with_extension("result.json");
    let json = serde_json::to_string_pretty(&cmd).map_err(|e| e.to_string())?;
    fs::write(&cmd_path, json).map_err(|e| format!("write elevate cmd: {e}"))?;

    launch_helper_uac(&cmd_path)?;

    let deadline = Instant::now() + Duration::from_secs(120);
    while Instant::now() < deadline {
        if result_path.exists() {
            let body = fs::read_to_string(&result_path)
                .map_err(|e| format!("read elevate result: {e}"))?;
            let _ = fs::remove_file(&cmd_path);
            let _ = fs::remove_file(&result_path);
            let parsed: ElevateResult =
                serde_json::from_str(&body).map_err(|e| format!("parse elevate result: {e}"))?;
            return if parsed.ok {
                Ok(parsed.message)
            } else {
                Err(parsed.message)
            };
        }
        thread::sleep(Duration::from_millis(120));
    }
    let _ = fs::remove_file(&cmd_path);
    Err("等待管理員提權逾時（可能已取消 UAC）".into())
}

#[cfg(windows)]
fn launch_helper_uac(cmd_path: &std::path::Path) -> Result<(), String> {
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

    let exe = std::env::current_exe().map_err(|e| format!("exe path: {e}"))?;
    let exe_str = exe.to_string_lossy();
    let params = format!(
        "--elevate-helper --cmd-file \"{}\"",
        cmd_path.to_string_lossy()
    );
    let verb_w: Vec<u16> = "runas\0".encode_utf16().collect();
    let exe_w: Vec<u16> = exe_str.encode_utf16().chain(std::iter::once(0)).collect();
    let params_w: Vec<u16> = params.encode_utf16().chain(std::iter::once(0)).collect();

    let res = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb_w.as_ptr(),
            exe_w.as_ptr(),
            params_w.as_ptr(),
            std::ptr::null(),
            SW_HIDE,
        )
    };
    if (res as isize) > 32 {
        Ok(())
    } else {
        Err("已取消 UAC 提權或無法啟動管理員幫手".into())
    }
}

#[cfg(not(windows))]
fn launch_helper_uac(_cmd_path: &std::path::Path) -> Result<(), String> {
    Err("elevation helper is Windows-only".into())
}

/// Parse argv for helper mode. Returns Some(exit_code) when this process should exit.
pub fn maybe_run_from_args(args: &[String]) -> Option<i32> {
    if !args.iter().any(|a| a == "--elevate-helper") {
        return None;
    }
    let mut cmd_file: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--cmd-file" {
            if let Some(v) = args.get(i + 1) {
                cmd_file = Some(v.clone());
                i += 2;
                continue;
            }
        }
        if let Some(rest) = args[i].strip_prefix("--cmd-file=") {
            cmd_file = Some(rest.to_string());
        }
        i += 1;
    }
    match cmd_file {
        Some(path) => Some(run_elevate_helper(&path)),
        None => Some(2),
    }
}
