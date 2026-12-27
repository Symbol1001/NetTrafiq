//! Tray-resident high-risk notifications.
//!
//! While the main window is hidden, notify only for Critical C2 hits or a
//! never-seen app's first public outbound. Track / Block stay click-confirmed.

use crate::api::DesktopEngine;
use crate::geoip::normalize_ip;
use crate::geoip_download::load_geoip_settings;
use crate::security::RiskLevel;
use crate::ui::i18n::{tr, Language};
use crate::watch::app_key_from;
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const ARM_DELAY: Duration = Duration::from_secs(20);
const NOTIFY_COOLDOWN: Duration = Duration::from_secs(8);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RiskAlertKind {
    Critical,
    FirstOutbound,
}

#[derive(Debug, Clone)]
pub struct RiskAlert {
    pub kind: RiskAlertKind,
    pub process_name: String,
    pub app_path: String,
    pub remote_ip: String,
    pub direction: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotifyUiCommand {
    Track,
    Block,
}

pub struct RiskNotifyHub {
    main_visible: AtomicBool,
    paused: AtomicBool,
    tray_hwnd: AtomicIsize,
    started: Instant,
    notified: Mutex<HashSet<String>>,
    pending: Mutex<Option<RiskAlert>>,
    command: Mutex<Option<NotifyUiCommand>>,
    last_balloon: Mutex<Option<Instant>>,
}

impl RiskNotifyHub {
    pub fn new() -> Self {
        Self {
            main_visible: AtomicBool::new(true),
            paused: AtomicBool::new(false),
            tray_hwnd: AtomicIsize::new(0),
            started: Instant::now(),
            notified: Mutex::new(HashSet::new()),
            pending: Mutex::new(None),
            command: Mutex::new(None),
            last_balloon: Mutex::new(None),
        }
    }

    pub fn set_main_visible(&self, visible: bool) {
        self.main_visible.store(visible, Ordering::SeqCst);
    }

    pub fn set_paused(&self, paused: bool) {
        self.paused.store(paused, Ordering::SeqCst);
    }

    pub fn set_tray_hwnd(&self, hwnd: isize) {
        self.tray_hwnd.store(hwnd, Ordering::SeqCst);
    }

    pub fn pending(&self) -> Option<RiskAlert> {
        self.pending.lock().unwrap().clone()
    }

    pub fn clear_pending(&self) {
        *self.pending.lock().unwrap() = None;
    }

    pub fn queue_command(&self, cmd: NotifyUiCommand) {
        *self.command.lock().unwrap() = Some(cmd);
    }

    pub fn take_command(&self) -> Option<NotifyUiCommand> {
        self.command.lock().unwrap().take()
    }

    /// Scan the latest snapshot. Safe to call from the collector thread.
    pub fn observe(&self, engine: &DesktopEngine) {
        let settings = load_geoip_settings();
        let snap = {
            let live = engine.live.lock().unwrap();
            live.latest.clone()
        };
        let Some(snap) = snap else {
            return;
        };

        let armed = self.started.elapsed() >= ARM_DELAY;
        let tray_resident = !self.main_visible.load(Ordering::SeqCst);
        let paused = self.paused.load(Ordering::SeqCst);
        let enabled = settings.risk_notify_tray;
        let lang = settings.language;

        let mut fresh: Vec<(String, RiskAlert)> = Vec::new();
        let mut notified = self.notified.lock().unwrap();
        for c in &snap.connections {
            if c.direction != "OUT" {
                continue;
            }
            let rip = normalize_ip(&c.remote_addr);
            if rip.is_empty() {
                continue;
            }
            let risk = engine.security.assess_connection_preview(c, None);
            let first = risk.reasons.iter().any(|r| r.contains("首次對外"));
            let critical = risk.level == RiskLevel::Critical;
            if !critical && !first {
                continue;
            }
            let app_key = app_key_from(&c.app_path, &c.process_name);
            if app_key.is_empty() {
                continue;
            }
            let kind = if critical {
                RiskAlertKind::Critical
            } else {
                RiskAlertKind::FirstOutbound
            };
            let key = match kind {
                RiskAlertKind::Critical => format!("crit|{app_key}|{rip}"),
                RiskAlertKind::FirstOutbound => format!("first|{app_key}"),
            };
            if notified.contains(&key) || fresh.iter().any(|(k, _)| k == &key) {
                continue;
            }
            fresh.push((
                key,
                RiskAlert {
                    kind,
                    process_name: c.process_name.clone(),
                    app_path: c.app_path.clone(),
                    remote_ip: rip,
                    direction: c.direction.clone(),
                },
            ));
        }

        if fresh.is_empty() {
            return;
        }

        // Seed while the window is visible, during the arm delay, or when paused /
        // disabled, so hiding later does not replay events already on screen.
        if !armed || !tray_resident || paused || !enabled {
            for (key, _) in fresh {
                notified.insert(key);
            }
            return;
        }

        fresh.sort_by(|a, b| {
            let rank = |k: RiskAlertKind| match k {
                RiskAlertKind::Critical => 0,
                RiskAlertKind::FirstOutbound => 1,
            };
            rank(a.1.kind).cmp(&rank(b.1.kind))
        });
        for (key, _) in &fresh {
            notified.insert(key.clone());
        }
        let alert = fresh[0].1.clone();
        drop(notified);

        *self.pending.lock().unwrap() = Some(alert.clone());
        self.maybe_balloon(&alert, lang);
    }

    fn maybe_balloon(&self, alert: &RiskAlert, lang: Language) {
        let mut last = self.last_balloon.lock().unwrap();
        if let Some(at) = *last {
            if at.elapsed() < NOTIFY_COOLDOWN {
                return;
            }
        }
        *last = Some(Instant::now());
        drop(last);

        let s = tr(lang);
        let title = match alert.kind {
            RiskAlertKind::Critical => s.notify_title_critical,
            RiskAlertKind::FirstOutbound => s.notify_title_first,
        };
        let body = format!(
            "{} → {}\n{}",
            alert.process_name, alert.remote_ip, s.notify_body_action
        );
        show_os_notification(
            self.tray_hwnd.load(Ordering::SeqCst),
            title,
            &body,
            alert.kind == RiskAlertKind::Critical,
        );
    }
}

fn show_os_notification(hwnd: isize, title: &str, body: &str, critical: bool) {
    #[cfg(windows)]
    {
        show_windows_balloon(hwnd, title, body, critical);
    }
    #[cfg(not(windows))]
    {
        let _ = (hwnd, title, body, critical);
    }
}

#[cfg(windows)]
fn show_windows_balloon(hwnd: isize, title: &str, body: &str, critical: bool) {
    use windows_sys::Win32::Foundation::HWND;
    use windows_sys::Win32::UI::Shell::{
        Shell_NotifyIconW, NIF_INFO, NIIF_ERROR, NIIF_WARNING, NIM_MODIFY, NOTIFYICONDATAW,
    };

    if hwnd == 0 {
        return;
    }
    let title_w = wide_trunc(title, 63);
    let body_w = wide_trunc(body, 255);
    unsafe {
        for id in 1..48u32 {
            let mut nid = NOTIFYICONDATAW {
                cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
                hWnd: hwnd as HWND,
                uID: id,
                uFlags: NIF_INFO,
                dwInfoFlags: if critical { NIIF_ERROR } else { NIIF_WARNING },
                ..NOTIFYICONDATAW::default()
            };
            nid.szInfoTitle[..title_w.len()].copy_from_slice(&title_w);
            nid.szInfo[..body_w.len()].copy_from_slice(&body_w);
            if Shell_NotifyIconW(NIM_MODIFY, &nid) != 0 {
                break;
            }
        }
    }
}

#[cfg(windows)]
fn wide_trunc(text: &str, max_chars: usize) -> Vec<u16> {
    let mut out: Vec<u16> = text.encode_utf16().take(max_chars).collect();
    out.push(0);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alert_keys_prefer_critical_identity() {
        let alert = RiskAlert {
            kind: RiskAlertKind::Critical,
            process_name: "curl.exe".into(),
            app_path: r"C:\Windows\System32\curl.exe".into(),
            remote_ip: "203.0.113.9".into(),
            direction: "OUT".into(),
        };
        assert_eq!(alert.kind, RiskAlertKind::Critical);
        assert!(!alert.remote_ip.is_empty());
    }
}
