//! Security Guard: Live Risk Detection + Watch Mode (baseline / app-track).

use crate::api::{DesktopEngine, GeoSnapshot};
use crate::collector::ConnectionInfo;
use crate::enforce::{kill_tcp_connection, terminate_process};
use crate::geoip::normalize_ip;
use crate::geoip_download::{load_geoip_settings, save_geoip_settings};
use crate::integrity::short_hash;
use crate::security::{IntelUpdatePhase, RiskLevel, SignatureStatus, TrustAllowlist};
use crate::storage::app_data_dir;
use crate::ui::format::{format_bytes, format_endpoint, format_uptime};
use crate::ui::i18n::Strings;
use crate::ui::icons::{inline_icon, IconKind};
use crate::ui::table_layout::{flex_table, ColSpec};
use crate::ui::theme::{
    aligned_row, card_frame_for, centered_header_cell, pill_badge_for, ThemePalette,
};
use crate::watch::{app_key_of, WatchKind, WatchRuntime, WatchStatus};
use chrono::Local;
use eframe::egui::{self, Color32, RichText};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const LIVE_RISK_LOG_CAP: usize = 400;
const LIVE_RISK_TTL_SECS: f64 = 45.0 * 60.0;

#[derive(Debug, Clone)]
struct LiveRiskEntry {
    first_seen: f64,
    last_seen: f64,
    active: bool,
    process_name: String,
    app_path: String,
    pid: Option<u32>,
    proto: String,
    status: String,
    direction: String,
    local_addr: String,
    local_port: Option<u16>,
    remote_ip: String,
    remote_port: Option<u16>,
    level: RiskLevel,
    reasons: Vec<String>,
    geo_label: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecuritySubTab {
    LiveRisk,
    WatchMode,
    TrustedList,
}

pub struct SecurityViewState {
    pub watch: WatchRuntime,
    pub sub_tab: SecuritySubTab,
    pub show_medium_risks: bool,
    /// Which Watch Mode workbench the user is configuring (baseline vs single-app).
    pub watch_kind_ui: WatchKind,
    /// Selected live app for Watch Mode app-track: (app_path, process_name).
    pub watch_pick_app: Option<(String, String)>,
    /// When true, app-track / baseline also records LAN/Tailscale remotes (still skips loopback).
    pub watch_include_private: bool,
    /// Accumulated live-risk detections (tracking log), newest first by first_seen.
    live_risk_log: HashMap<String, LiveRiskEntry>,
    /// Selected Live Risk row keys for batch actions.
    selected_risk_keys: HashSet<String>,
    /// Critical C2 prompt awaiting one-click suggested block (remote_ip, process, app_path, direction).
    critical_prompt: Option<CriticalPrompt>,
    /// Session counters for today's summary (reset at local midnight).
    day_key: String,
    day_critical_hits: u32,
    day_high_hits: u32,
    day_new_proc_hits: u32,
    pub feedback: Option<(String, bool, Instant)>,
}

#[derive(Debug, Clone)]
struct CriticalPrompt {
    remote_ip: String,
    process_name: String,
    app_path: String,
    direction: String,
    shown_at: Instant,
}

impl Default for SecurityViewState {
    fn default() -> Self {
        Self {
            watch: WatchRuntime::start(),
            sub_tab: SecuritySubTab::LiveRisk,
            show_medium_risks: true,
            watch_kind_ui: WatchKind::BaselineDiff,
            watch_pick_app: None,
            watch_include_private: true,
            live_risk_log: HashMap::new(),
            selected_risk_keys: HashSet::new(),
            critical_prompt: None,
            day_key: Local::now().format("%Y-%m-%d").to_string(),
            day_critical_hits: 0,
            day_high_hits: 0,
            day_new_proc_hits: 0,
            feedback: None,
        }
    }
}

pub enum SecurityUiAction {
    OpenOfflineDownloads,
}

impl SecurityViewState {
    pub fn toast(&mut self, msg: impl Into<String>, is_error: bool) {
        self.feedback = Some((msg.into(), is_error, Instant::now()));
    }

    /// Returns `(critical_hits, high_hits, first_outbound_apps)` for today's Overview summary.
    pub fn today_summary_counts(&self) -> (u32, u32, u32) {
        (
            self.day_critical_hits,
            self.day_high_hits,
            self.day_new_proc_hits,
        )
    }

    pub fn ingest_live(
        &mut self,
        sample_seq: u64,
        conns: &[ConnectionInfo],
        geo: &GeoSnapshot,
        engine: &DesktopEngine,
    ) {
        self.watch
            .ingest(sample_seq, conns, geo, &engine.security);
        self.ingest_live_risk_log(conns, geo, engine);
    }

    fn roll_day_counters_if_needed(&mut self) {
        let today = Local::now().format("%Y-%m-%d").to_string();
        if self.day_key != today {
            self.day_key = today;
            self.day_critical_hits = 0;
            self.day_high_hits = 0;
            self.day_new_proc_hits = 0;
        }
    }

    fn ingest_live_risk_log(
        &mut self,
        conns: &[ConnectionInfo],
        geo: &GeoSnapshot,
        engine: &DesktopEngine,
    ) {
        self.roll_day_counters_if_needed();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs_f64())
            .unwrap_or(0.0);

        for entry in self.live_risk_log.values_mut() {
            entry.active = false;
        }

        for c in conns {
            let rip = normalize_ip(&c.remote_addr);
            let geo_label = if rip.is_empty() {
                "-".into()
            } else {
                geo.ip_map
                    .get(&rip)
                    .map(|g| g.label.clone())
                    .unwrap_or_else(|| "-".into())
            };
            let risk = engine
                .security
                .assess_connection_with_geo(c, Some(geo_label.as_str()));
            if risk.level < RiskLevel::Medium {
                continue;
            }
            if rip.is_empty() {
                continue;
            }
            let key = format!(
                "{}|{}|{}",
                app_key_of(c),
                rip,
                c.remote_port.unwrap_or(0)
            );

            let mut escalated = false;
            let mut is_new = false;
            if let Some(entry) = self.live_risk_log.get_mut(&key) {
                entry.last_seen = now;
                entry.active = true;
                entry.pid = c.pid.or(entry.pid);
                entry.status = c.status.clone();
                entry.direction = c.direction.clone();
                entry.local_addr = c.local_addr.clone();
                entry.local_port = c.local_port;
                entry.proto = c.proto.clone();
                if risk.level > entry.level {
                    // Escalation counts as a fresh log hit — bump to top.
                    entry.first_seen = now;
                    entry.level = risk.level;
                    escalated = true;
                } else {
                    entry.level = risk.level;
                }
                if !risk.reasons.is_empty() {
                    entry.reasons = risk.reasons.clone();
                }
                if geo_label != "-" {
                    entry.geo_label = geo_label;
                }
                if !c.app_path.is_empty() {
                    entry.app_path = c.app_path.clone();
                }
                if !c.process_name.is_empty() {
                    entry.process_name = c.process_name.clone();
                }
            } else {
                is_new = true;
                self.live_risk_log.insert(
                    key,
                    LiveRiskEntry {
                        first_seen: now,
                        last_seen: now,
                        active: true,
                        process_name: c.process_name.clone(),
                        app_path: c.app_path.clone(),
                        pid: c.pid,
                        proto: c.proto.clone(),
                        status: c.status.clone(),
                        direction: c.direction.clone(),
                        local_addr: c.local_addr.clone(),
                        local_port: c.local_port,
                        remote_ip: rip.clone(),
                        remote_port: c.remote_port,
                        level: risk.level,
                        reasons: risk.reasons.clone(),
                        geo_label,
                    },
                );
            }
            if is_new || escalated {
                self.note_day_hit(risk.level, &risk.reasons);
                if risk.level == RiskLevel::Critical && risk.threat_feed.is_some() {
                    self.arm_critical_prompt(c, &rip);
                }
            }
        }

        self.live_risk_log
            .retain(|_, e| now - e.last_seen <= LIVE_RISK_TTL_SECS);
        self.selected_risk_keys
            .retain(|k| self.live_risk_log.contains_key(k));

        if self.live_risk_log.len() > LIVE_RISK_LOG_CAP {
            let mut keys: Vec<(String, f64)> = self
                .live_risk_log
                .iter()
                .map(|(k, e)| (k.clone(), e.first_seen))
                .collect();
            keys.sort_by(|a, b| {
                a.1.partial_cmp(&b.1)
                    .unwrap_or(std::cmp::Ordering::Equal)
            });
            let drop_n = self.live_risk_log.len() - LIVE_RISK_LOG_CAP;
            for (k, _) in keys.into_iter().take(drop_n) {
                self.live_risk_log.remove(&k);
                self.selected_risk_keys.remove(&k);
            }
        }
    }

    fn note_day_hit(&mut self, level: RiskLevel, reasons: &[String]) {
        match level {
            RiskLevel::Critical => self.day_critical_hits = self.day_critical_hits.saturating_add(1),
            RiskLevel::High => self.day_high_hits = self.day_high_hits.saturating_add(1),
            _ => {}
        }
        if reasons.iter().any(|r| r.contains("首次對外")) {
            self.day_new_proc_hits = self.day_new_proc_hits.saturating_add(1);
        }
    }

    fn arm_critical_prompt(&mut self, c: &ConnectionInfo, rip: &str) {
        self.critical_prompt = Some(CriticalPrompt {
            remote_ip: rip.to_string(),
            process_name: c.process_name.clone(),
            app_path: c.app_path.clone(),
            direction: c.direction.clone(),
            shown_at: Instant::now(),
        });
        self.toast(
            format!("Critical C2：{} → {rip}", c.process_name),
            true,
        );
    }

    fn live_risk_rows_newest_first(&self, min_level: RiskLevel) -> Vec<&LiveRiskEntry> {
        let mut rows: Vec<&LiveRiskEntry> = self
            .live_risk_log
            .values()
            .filter(|e| e.level >= min_level)
            .collect();
        rows.sort_by(|a, b| {
            b.first_seen
                .partial_cmp(&a.first_seen)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| b.level.cmp(&a.level))
        });
        rows
    }

    /// Start single-app tracking and switch to Watch Mode tab.
    pub fn start_track_app(
        &mut self,
        app_path: &str,
        process_name: &str,
        sample_seq: u64,
    ) -> Result<(), String> {
        self.watch.start_app_track(
            app_path,
            process_name,
            sample_seq,
            self.watch_include_private,
        )?;
        self.watch_pick_app = Some((app_path.to_string(), process_name.to_string()));
        self.watch_kind_ui = WatchKind::AppTrack;
        self.sub_tab = SecuritySubTab::WatchMode;
        Ok(())
    }

    pub fn show(
        &mut self,
        ui: &mut egui::Ui,
        sample_seq: u64,
        live_conns: &[ConnectionInfo],
        geo: &GeoSnapshot,
        engine: &DesktopEngine,
        p: ThemePalette,
        s: &Strings,
    ) -> Option<SecurityUiAction> {
        let ui_action: Option<SecurityUiAction> = None;

        if let Some((_, _, ts)) = &self.feedback {
            if ts.elapsed().as_secs_f32() > 5.0 {
                self.feedback = None;
            }
        }

        let intel_status = engine.security.intel_status();
        let intel_upd = engine.security.update_snapshot();
        let is_admin = engine.enforce.is_admin();
        let fw_active = engine.enforce.is_enabled();

        // Top shared banner: threat intel + admin
        card_frame_for(p).show(ui, |ui| {
            aligned_row(ui, 28.0, |ui| {
                if intel_status.ip_count > 0 || intel_status.cidr_count > 0 {
                    let upd_str = intel_status
                        .last_updated
                        .as_deref()
                        .map(|d| format!(" · {d}"))
                        .unwrap_or_default();
                    let age_str = intel_status
                        .age_days
                        .map(|d| format!(" · {d}d"))
                        .unwrap_or_default();
                    let hash_str = intel_status
                        .feeds_sha256
                        .as_deref()
                        .map(|h| format!(" · SHA {}", short_hash(h)))
                        .unwrap_or_default();
                    pill_badge_for(
                        ui,
                        &format!(
                            "Threat IP: {} IP / {} CIDR{upd_str}{age_str}{hash_str}",
                            intel_status.ip_count, intel_status.cidr_count
                        ),
                        if intel_status.update_recommended {
                            p.warning
                        } else {
                            p.success
                        },
                        p.mode,
                    );
                } else {
                    pill_badge_for(ui, s.sec_intel_missing, p.warning, p.mode);
                }

                let updating = intel_upd.phase == IntelUpdatePhase::Running;
                if updating {
                    ui.label(RichText::new(&intel_upd.message).color(p.accent).size(11.5));
                    ui.ctx()
                        .request_repaint_after(std::time::Duration::from_millis(120));
                }

                ui.separator();

                if is_admin {
                    let lbl = if fw_active {
                        s.sec_admin_active
                    } else {
                        s.sec_admin_ready
                    };
                    pill_badge_for(
                        ui,
                        lbl,
                        if fw_active { p.success } else { p.accent },
                        p.mode,
                    );
                } else {
                    pill_badge_for(ui, s.sec_non_admin, p.warning, p.mode);
                }

                if self.watch.is_active() {
                    ui.separator();
                    pill_badge_for(
                        ui,
                        &format!(
                            "{} · {}",
                            s.sec_watch_recording,
                            format_uptime(self.watch.elapsed_secs())
                        ),
                        p.accent,
                        p.mode,
                    );
                }
            });

            if intel_upd.phase == IntelUpdatePhase::Done || intel_upd.phase == IntelUpdatePhase::Failed
            {
                ui.add_space(3.0);
                let col = if intel_upd.phase == IntelUpdatePhase::Done {
                    p.success
                } else {
                    p.warning
                };
                ui.label(RichText::new(&intel_upd.message).color(col).size(11.0));
            }

            if intel_status.update_recommended
                && (intel_status.ip_count > 0 || intel_status.cidr_count > 0)
            {
                ui.add_space(2.0);
                ui.label(
                    RichText::new(s.sec_intel_stale)
                        .color(p.warning)
                        .size(11.0),
                );
            }

            if let Some((ref msg, is_err, _)) = self.feedback {
                ui.add_space(2.0);
                pill_badge_for(
                    ui,
                    msg,
                    if is_err { p.danger } else { p.success },
                    p.mode,
                );
            }
        });

        ui.add_space(6.0);

        // Today's lightweight security summary
        let watch_active = if self.watch.is_active() { 1u32 } else { 0 };
        let deny_active = engine
            .policy
            .list_rules()
            .into_iter()
            .filter(|r| r.enabled && !r.is_expired() && r.action == "deny")
            .count();
        card_frame_for(p).show(ui, |ui| {
            aligned_row(ui, 26.0, |ui| {
                ui.label(
                    RichText::new(format!("{} ({})", s.sec_summary_title, self.day_key))
                        .strong()
                        .size(12.5),
                );
                pill_badge_for(
                    ui,
                    &format!("{} {}", s.sec_summary_critical, self.day_critical_hits),
                    if self.day_critical_hits > 0 {
                        p.danger
                    } else {
                        p.text_muted
                    },
                    p.mode,
                );
                pill_badge_for(
                    ui,
                    &format!("{} {}", s.sec_summary_high, self.day_high_hits),
                    if self.day_high_hits > 0 {
                        p.orange
                    } else {
                        p.text_muted
                    },
                    p.mode,
                );
                pill_badge_for(
                    ui,
                    &format!("{} {}", s.sec_summary_new_proc, self.day_new_proc_hits),
                    p.accent,
                    p.mode,
                );
                pill_badge_for(
                    ui,
                    &format!("{} {watch_active}", s.sec_summary_watch),
                    if watch_active > 0 { p.accent } else { p.text_muted },
                    p.mode,
                );
                pill_badge_for(
                    ui,
                    &format!("{} {deny_active}", s.sec_summary_deny),
                    if deny_active > 0 { p.danger } else { p.text_muted },
                    p.mode,
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button(s.sec_export_report).clicked() {
                        match self.export_daily_report(engine, s) {
                            Ok(path) => self.toast(format!("{}: {}", s.sec_export_ok, path.display()), false),
                            Err(e) => self.toast(e, true),
                        }
                    }
                    if ui.button(s.sec_export_plain_report).clicked() {
                        match self.export_plain_daily_report(engine, geo, s) {
                            Ok(path) => self.toast(format!("{}: {}", s.sec_export_ok, path.display()), false),
                            Err(e) => self.toast(e, true),
                        }
                    }
                });
            });
        });

        ui.add_space(6.0);

        let mut pending_sec_act: Option<SecAction> = None;

        // Critical C2 one-click suggested block (still requires a click; never auto-enforces)
        if let Some(prompt) = self.critical_prompt.clone() {
            if prompt.shown_at.elapsed().as_secs() > 120 {
                self.critical_prompt = None;
            } else {
                card_frame_for(p).show(ui, |ui| {
                    aligned_row(ui, 30.0, |ui| {
                        inline_icon(ui, IconKind::Alert, 16.0, p.danger);
                        ui.label(
                            RichText::new(format!(
                                "{} {} → {}",
                                s.sec_critical_banner, prompt.process_name, prompt.remote_ip
                            ))
                            .strong()
                            .color(p.danger)
                            .size(13.0),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.button(s.sec_critical_dismiss).clicked() {
                                self.critical_prompt = None;
                            }
                            let crit_block = ui.add_enabled(
                                is_admin,
                                egui::Button::new(
                                    RichText::new(s.sec_critical_block_now)
                                        .strong()
                                        .color(p.danger),
                                ),
                            );
                            if !is_admin {
                                crit_block.clone().on_hover_text(s.pol_need_admin_edit);
                            }
                            if crit_block.clicked() {
                                pending_sec_act = Some(SecAction::BlockRule {
                                    process: prompt.process_name.clone(),
                                    app_path: prompt.app_path.clone(),
                                    remote_ip: prompt.remote_ip.clone(),
                                    direction: prompt.direction.clone(),
                                });
                                self.critical_prompt = None;
                            }
                        });
                    });
                });
                ui.add_space(4.0);
            }
        }

        ui.add_space(4.0);

        // Sub-tab switcher
        aligned_row(ui, 28.0, |ui| {
            let live_sel = self.sub_tab == SecuritySubTab::LiveRisk;
            let watch_sel = self.sub_tab == SecuritySubTab::WatchMode;
            let trust_sel = self.sub_tab == SecuritySubTab::TrustedList;
            if ui
                .selectable_label(live_sel, s.sec_tab_live_risk)
                .clicked()
            {
                self.sub_tab = SecuritySubTab::LiveRisk;
            }
            if ui
                .selectable_label(watch_sel, s.sec_tab_watch_mode)
                .clicked()
            {
                self.sub_tab = SecuritySubTab::WatchMode;
            }
            if ui
                .selectable_label(trust_sel, s.sec_tab_trust)
                .clicked()
            {
                self.sub_tab = SecuritySubTab::TrustedList;
            }
        });
        ui.add_space(4.0);

        match self.sub_tab {
            SecuritySubTab::LiveRisk => {
                self.draw_live_risk(
                    ui,
                    live_conns,
                    geo,
                    engine,
                    sample_seq,
                    p,
                    s,
                    is_admin,
                    &mut pending_sec_act,
                );
            }
            SecuritySubTab::WatchMode => {
                self.draw_watch_mode(
                    ui,
                    live_conns,
                    sample_seq,
                    p,
                    s,
                    is_admin,
                    &mut pending_sec_act,
                );
            }
            SecuritySubTab::TrustedList => {
                self.draw_trusted_list(ui, engine, p, s);
            }
        }

        if let Some(act) = pending_sec_act {
            match act {
                SecAction::RevealPath(path) => {
                    let _ = Command::new("explorer.exe")
                        .arg(format!("/select,{path}"))
                        .spawn();
                }
                SecAction::BlockRule {
                    process,
                    app_path,
                    remote_ip,
                    direction,
                } => {
                    let dir = if direction.eq_ignore_ascii_case("IN") {
                        "in"
                    } else {
                        "out"
                    };
                    match engine.remember_rule(
                        &process,
                        &app_path,
                        &remote_ip,
                        dir,
                        "deny",
                        None,
                        "security-guard-block",
                    ) {
                        Ok((_, enf)) => {
                            let msg = if enf.enforce_enabled {
                                format!(
                                    "Blocked & synced to Windows Firewall: {process} -> {remote_ip}"
                                )
                            } else {
                                format!("Saved deny rule: {process} -> {remote_ip}")
                            };
                            self.toast(msg, false);
                        }
                        Err(e) => self.toast(e, true),
                    }
                }
                SecAction::KillTcp {
                    local_addr,
                    local_port,
                    remote_addr,
                    remote_port,
                } => match kill_tcp_connection(&local_addr, local_port, &remote_addr, remote_port)
                {
                    Ok(()) => self.toast(format!("TCP closed -> {remote_addr}"), false),
                    Err(e) => self.toast(e, true),
                },
                SecAction::TerminatePid(pid, name) => match terminate_process(pid) {
                    Ok(()) => self.toast(format!("Terminated {name} (PID {pid})"), false),
                    Err(e) => self.toast(e, true),
                },
                SecAction::TrackApp {
                    app_path,
                    process_name,
                } => match self.start_track_app(&app_path, &process_name, sample_seq) {
                    Ok(()) => {
                        // Seed from the current snapshot so endpoints appear immediately.
                        self.watch.ingest(
                            sample_seq,
                            live_conns,
                            geo,
                            &engine.security,
                        );
                        self.toast(
                            format!("{}: {process_name}", s.sec_watch_track_started),
                            false,
                        );
                    }
                    Err(e) => self.toast(e, true),
                },
                SecAction::TrustApp { app_path, process_name } => {
                    self.trust_app(engine, &app_path, &process_name, s);
                }
                SecAction::TrustIp { ip } => {
                    self.trust_ip(engine, &ip, s);
                }
                SecAction::BatchTrack(items) => {
                    let mut ok = 0usize;
                    for (app_path, process_name) in items {
                        if self
                            .start_track_app(&app_path, &process_name, sample_seq)
                            .is_ok()
                        {
                            ok += 1;
                        }
                    }
                    if ok > 0 {
                        self.watch
                            .ingest(sample_seq, live_conns, geo, &engine.security);
                        self.toast(format!("{} ({ok})", s.sec_batch_track_ok), false);
                    }
                }
                SecAction::BatchBlock(items) => {
                    let mut n = 0usize;
                    for (process, app_path, remote_ip, direction) in items {
                        let dir = if direction.eq_ignore_ascii_case("IN") {
                            "in"
                        } else {
                            "out"
                        };
                        if engine
                            .remember_rule(
                                &process,
                                &app_path,
                                &remote_ip,
                                dir,
                                "deny",
                                None,
                                "security-guard-batch-block",
                            )
                            .is_ok()
                        {
                            n += 1;
                        }
                    }
                    if n == 0 && !engine.enforce.is_admin() {
                        self.toast(s.pol_need_admin_edit.to_string(), true);
                    } else {
                        self.toast(format!("{} ({n})", s.sec_batch_block_ok), false);
                    }
                }
                SecAction::BatchClear(keys) => {
                    for k in keys {
                        self.live_risk_log.remove(&k);
                        self.selected_risk_keys.remove(&k);
                    }
                    self.toast(s.sec_batch_clear_ok, false);
                }
            }
        }

        ui_action
    }

    fn trust_app(
        &mut self,
        engine: &DesktopEngine,
        app_path: &str,
        process_name: &str,
        s: &Strings,
    ) {
        let mut settings = load_geoip_settings();
        let key = if !app_path.trim().is_empty() {
            app_path.trim().to_string()
        } else {
            process_name.trim().to_string()
        };
        if key.is_empty() {
            return;
        }
        let lower = key.to_ascii_lowercase();
        if !settings
            .trusted_apps
            .iter()
            .any(|a| a.eq_ignore_ascii_case(&lower))
        {
            settings.trusted_apps.push(lower);
            save_geoip_settings(&settings);
        }
        engine.security.set_allowlist(TrustAllowlist::from_lists(
            &settings.trusted_apps,
            &settings.trusted_ips,
        ));
        // Soft-clear matching live risk rows.
        self.live_risk_log.retain(|_, e| {
            !(e.app_path.eq_ignore_ascii_case(app_path)
                || e.process_name.eq_ignore_ascii_case(process_name))
        });
        self.toast(format!("{}: {key}", s.sec_trust_app_ok), false);
    }

    fn trust_ip(&mut self, engine: &DesktopEngine, ip: &str, s: &Strings) {
        let cleaned = normalize_ip(ip);
        if cleaned.is_empty() {
            return;
        }
        let mut settings = load_geoip_settings();
        if !settings
            .trusted_ips
            .iter()
            .any(|a| normalize_ip(a) == cleaned)
        {
            settings.trusted_ips.push(cleaned.clone());
            save_geoip_settings(&settings);
        }
        engine.security.set_allowlist(TrustAllowlist::from_lists(
            &settings.trusted_apps,
            &settings.trusted_ips,
        ));
        self.live_risk_log
            .retain(|_, e| normalize_ip(&e.remote_ip) != cleaned);
        self.toast(format!("{}: {cleaned}", s.sec_trust_ip_ok), false);
    }

    fn untrust_app(&mut self, engine: &DesktopEngine, key: &str, s: &Strings) {
        let mut settings = load_geoip_settings();
        let before = settings.trusted_apps.len();
        settings
            .trusted_apps
            .retain(|a| !a.eq_ignore_ascii_case(key));
        if settings.trusted_apps.len() != before {
            save_geoip_settings(&settings);
            engine.security.set_allowlist(TrustAllowlist::from_lists(
                &settings.trusted_apps,
                &settings.trusted_ips,
            ));
            self.toast(format!("{}: {key}", s.sec_trust_removed), false);
        }
    }

    fn untrust_ip(&mut self, engine: &DesktopEngine, ip: &str, s: &Strings) {
        let cleaned = normalize_ip(ip);
        if cleaned.is_empty() {
            return;
        }
        let mut settings = load_geoip_settings();
        let before = settings.trusted_ips.len();
        settings
            .trusted_ips
            .retain(|a| normalize_ip(a) != cleaned);
        if settings.trusted_ips.len() != before {
            save_geoip_settings(&settings);
            engine.security.set_allowlist(TrustAllowlist::from_lists(
                &settings.trusted_apps,
                &settings.trusted_ips,
            ));
            self.toast(format!("{}: {cleaned}", s.sec_trust_removed), false);
        }
    }

    fn draw_trusted_list(
        &mut self,
        ui: &mut egui::Ui,
        engine: &DesktopEngine,
        p: ThemePalette,
        s: &Strings,
    ) {
        let settings = load_geoip_settings();
        let mut remove_app: Option<String> = None;
        let mut remove_ip: Option<String> = None;

        card_frame_for(p).show(ui, |ui| {
            ui.label(
                RichText::new(s.sec_trust_hint)
                    .color(p.text_muted)
                    .size(11.5),
            );
            ui.add_space(8.0);

            ui.label(
                RichText::new(format!(
                    "{} ({})",
                    s.sec_trust_apps_title,
                    settings.trusted_apps.len()
                ))
                .strong()
                .color(p.text_primary)
                .size(12.5),
            );
            ui.add_space(4.0);
            if settings.trusted_apps.is_empty() {
                ui.label(
                    RichText::new(s.sec_trust_empty)
                        .color(p.text_muted)
                        .size(12.0),
                );
            } else {
                egui::ScrollArea::vertical()
                    .id_salt("trusted_apps_list")
                    .max_height(180.0)
                    .show(ui, |ui| {
                        for app in &settings.trusted_apps {
                            aligned_row(ui, 24.0, |ui| {
                                ui.label(
                                    RichText::new(app.as_str())
                                        .color(p.text_secondary)
                                        .size(12.0),
                                );
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui.small_button(s.sec_trust_remove).clicked() {
                                            remove_app = Some(app.clone());
                                        }
                                    },
                                );
                            });
                        }
                    });
            }

            ui.add_space(10.0);
            ui.separator();
            ui.add_space(8.0);

            ui.label(
                RichText::new(format!(
                    "{} ({})",
                    s.sec_trust_ips_title,
                    settings.trusted_ips.len()
                ))
                .strong()
                .color(p.text_primary)
                .size(12.5),
            );
            ui.add_space(4.0);
            if settings.trusted_ips.is_empty() {
                ui.label(
                    RichText::new(s.sec_trust_empty)
                        .color(p.text_muted)
                        .size(12.0),
                );
            } else {
                egui::ScrollArea::vertical()
                    .id_salt("trusted_ips_list")
                    .max_height(180.0)
                    .show(ui, |ui| {
                        for ip in &settings.trusted_ips {
                            aligned_row(ui, 24.0, |ui| {
                                ui.label(
                                    RichText::new(ip.as_str())
                                        .color(p.text_secondary)
                                        .size(12.0),
                                );
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui.small_button(s.sec_trust_remove).clicked() {
                                            remove_ip = Some(ip.clone());
                                        }
                                    },
                                );
                            });
                        }
                    });
            }
        });

        if let Some(key) = remove_app {
            self.untrust_app(engine, &key, s);
        }
        if let Some(ip) = remove_ip {
            self.untrust_ip(engine, &ip, s);
        }
    }

    fn export_daily_report(
        &self,
        engine: &DesktopEngine,
        s: &Strings,
    ) -> Result<PathBuf, String> {
        let dir = app_data_dir().join("reports");
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let stamp = Local::now().format("%Y%m%d_%H%M%S");
        let path = dir.join(format!("security_report_{stamp}.md"));

        let mut md = String::new();
        md.push_str(&format!("# NetTrafiq Security Report ({})\n\n", self.day_key));
        md.push_str(&format!("- {}: {}\n", s.sec_summary_critical, self.day_critical_hits));
        md.push_str(&format!("- {}: {}\n", s.sec_summary_high, self.day_high_hits));
        md.push_str(&format!("- {}: {}\n", s.sec_summary_new_proc, self.day_new_proc_hits));
        md.push_str(&format!(
            "- {}: {}\n",
            s.sec_summary_watch,
            if self.watch.is_active() { 1 } else { 0 }
        ));
        let rules = engine.policy.list_rules();
        let deny_n = rules
            .iter()
            .filter(|r| r.enabled && !r.is_expired() && r.action == "deny")
            .count();
        md.push_str(&format!("- {}: {deny_n}\n\n", s.sec_summary_deny));

        md.push_str("## Live Risk (today log)\n\n");
        md.push_str("| Time | Level | Process | Remote | Geo | Reasons |\n");
        md.push_str("|---|---|---|---|---|---|\n");
        for e in self.live_risk_rows_newest_first(RiskLevel::Medium) {
            let (clock, _) = format_log_time(e.first_seen, e.last_seen);
            let remote = format_endpoint(&e.remote_ip, e.remote_port);
            let reasons = e.reasons.join("; ").replace('|', "/");
            md.push_str(&format!(
                "| {clock} | {:?} | {} | {remote} | {} | {reasons} |\n",
                e.level, e.process_name, e.geo_label
            ));
        }

        md.push_str("\n## Active Deny Policies\n\n");
        for r in rules
            .iter()
            .filter(|r| r.enabled && !r.is_expired() && r.action == "deny")
        {
            md.push_str(&format!(
                "- {} | {} | {} | {}\n",
                r.process_name, r.app_path, r.remote_cidr, r.direction
            ));
        }

        md.push_str("\n## Watch Session\n\n");
        if self.watch.is_active() {
            md.push_str(&format!(
                "- active elapsed={:.0}s endpoints={} timeline={}\n",
                self.watch.elapsed_secs(),
                self.watch.endpoint_count(),
                self.watch.timeline_newest_first().len()
            ));
        } else if let Some(last) = self.watch.recent_sessions().into_iter().next() {
            md.push_str(&format!(
                "- last session id={} kind={:?} status={:?}\n",
                last.id, last.kind, last.status
            ));
        } else {
            md.push_str("- (idle)\n");
        }

        // CSV sibling for spreadsheet tools (UTF-8 BOM).
        let csv_path = dir.join(format!("security_report_{stamp}.csv"));
        let mut csv = String::from("\u{FEFF}time,level,process,app_path,remote,geo,reasons\n");
        for e in self.live_risk_rows_newest_first(RiskLevel::Medium) {
            let (clock, _) = format_log_time(e.first_seen, e.last_seen);
            let remote = format_endpoint(&e.remote_ip, e.remote_port);
            let reasons = e.reasons.join("; ").replace('"', "'");
            csv.push_str(&format!(
                "\"{clock}\",\"{:?}\",\"{}\",\"{}\",\"{remote}\",\"{}\",\"{reasons}\"\n",
                e.level, e.process_name, e.app_path, e.geo_label
            ));
        }
        fs::write(&csv_path, csv).map_err(|e| e.to_string())?;
        fs::write(&path, md).map_err(|e| e.to_string())?;
        Ok(path)
    }

    fn export_plain_daily_report(
        &self,
        engine: &DesktopEngine,
        geo: &GeoSnapshot,
        s: &Strings,
    ) -> Result<PathBuf, String> {
        let dir = app_data_dir().join("reports");
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let stamp = Local::now().format("%Y%m%d_%H%M%S");
        let path = dir.join(format!("plain_security_report_{stamp}.md"));

        let (today_rx, today_tx) = engine.store.get_today_totals();
        let today_total = today_rx.saturating_add(today_tx);
        let top_apps = engine.get_top_apps(true, 5);
        let rules = engine.policy.list_rules();
        let active_denies: Vec<_> = rules
            .iter()
            .filter(|r| r.enabled && !r.is_expired() && r.action == "deny")
            .collect();

        let verdict = if self.day_critical_hits > 0 || self.day_high_hits > 0 {
            s.ov_today_status_alert
        } else if self.day_new_proc_hits > 0 {
            s.ov_today_status_notice
        } else {
            s.ov_today_status_ok
        };

        let mut md = String::new();
        md.push_str(&format!("# {} ({})\n\n", s.plain_rep_title, self.day_key));

        // 1. Today at a glance
        md.push_str(&format!("## {}\n\n", s.plain_rep_sec_overview));
        md.push_str(&format!("> **{}**\n\n", verdict));
        md.push_str(&format!(
            "- {}: **{}**（↓ {} / ↑ {}）\n",
            s.plain_rep_traffic_line,
            format_bytes(today_total),
            format_bytes(today_rx),
            format_bytes(today_tx)
        ));
        md.push_str(&format!(
            "- {}: {} · {}: {} · {}: {}\n\n",
            s.ov_summary_first_out,
            self.day_new_proc_hits,
            s.ov_summary_threats,
            self.day_critical_hits,
            s.ov_summary_high,
            self.day_high_hits
        ));

        // 2. Top 5 apps today
        md.push_str(&format!("## {}\n\n", s.plain_rep_sec_top_apps));
        if top_apps.is_empty() {
            md.push_str(&format!("- {}\n\n", s.ov_top_apps_empty));
        } else {
            for (idx, app) in top_apps.iter().enumerate() {
                md.push_str(&format!(
                    "{}. **{}** — {}（↓ {} / ↑ {}）\n",
                    idx + 1,
                    app.process_name,
                    format_bytes(app.total_bytes),
                    format_bytes(app.rx_bytes),
                    format_bytes(app.tx_bytes)
                ));
            }
            md.push('\n');
        }

        // 3. Notable or suspicious activity
        md.push_str(&format!("## {}\n\n", s.plain_rep_sec_alerts));
        let risk_rows = self.live_risk_rows_newest_first(RiskLevel::Medium);
        if risk_rows.is_empty() {
            md.push_str(&format!("- {}\n\n", s.plain_rep_no_alerts));
        } else {
            for e in risk_rows.iter().take(40) {
                let (clock, _) = format_log_time(e.first_seen, e.last_seen);
                let rip = normalize_ip(&e.remote_ip);
                let domain = geo.domain_map.get(&rip).map(String::as_str).unwrap_or("");
                let dest = if !domain.is_empty() {
                    format!("{domain} ({})", format_endpoint(&e.remote_ip, e.remote_port))
                } else {
                    format_endpoint(&e.remote_ip, e.remote_port)
                };
                let geo_part = if e.geo_label.is_empty() || e.geo_label == "-" {
                    String::new()
                } else {
                    format!(" [{}]", e.geo_label)
                };
                md.push_str(&format!(
                    "- **{}** `{}` → `{}`{}：{}\n",
                    clock,
                    e.process_name,
                    dest,
                    geo_part,
                    e.reasons.join("；")
                ));
            }
            md.push('\n');
        }

        // 4. Currently active block rules
        md.push_str(&format!("## {}\n\n", s.plain_rep_sec_blocked));
        if active_denies.is_empty() {
            md.push_str(&format!("- {}\n", s.plain_rep_no_blocked));
        } else {
            for r in active_denies {
                let target = if !r.remote_domain.is_empty() {
                    format!("{} ({})", r.remote_domain, r.remote_cidr)
                } else if r.remote_cidr.is_empty() || r.remote_cidr == "*" {
                    "* (all outbound)".to_string()
                } else {
                    r.remote_cidr.clone()
                };
                let proc_lbl = if r.process_name.is_empty() {
                    "*"
                } else {
                    &r.process_name
                };
                md.push_str(&format!(
                    "- **{}** → `{}` ({})\n",
                    proc_lbl, target, r.direction
                ));
            }
        }

        fs::write(&path, md).map_err(|e| e.to_string())?;
        Ok(path)
    }

    fn draw_live_risk(
        &mut self,
        ui: &mut egui::Ui,
        _live_conns: &[ConnectionInfo],
        _geo: &GeoSnapshot,
        engine: &DesktopEngine,
        _sample_seq: u64,
        p: ThemePalette,
        s: &Strings,
        is_admin: bool,
        pending_sec_act: &mut Option<SecAction>,
    ) {
        let min_level = if self.show_medium_risks {
            RiskLevel::Medium
        } else {
            RiskLevel::High
        };

        let mut clear_log = false;
        let mut show_medium = self.show_medium_risks;
        let log_empty = self.live_risk_log.is_empty();
        let risky_keys: Vec<String> = self
            .live_risk_rows_newest_first(min_level)
            .into_iter()
            .map(|e| {
                format!(
                    "{}|{}|{}",
                    crate::watch::app_key_from(&e.app_path, &e.process_name),
                    e.remote_ip,
                    e.remote_port.unwrap_or(0)
                )
            })
            .collect();
        // Prefer stable keys from the map itself.
        let mut keyed: Vec<(String, LiveRiskEntry)> = self
            .live_risk_log
            .iter()
            .filter(|(_, e)| e.level >= min_level)
            .map(|(k, e)| (k.clone(), e.clone()))
            .collect();
        keyed.sort_by(|a, b| {
            b.1.first_seen
                .partial_cmp(&a.1.first_seen)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| b.1.level.cmp(&a.1.level))
        });
        let _ = risky_keys;
        let has_crit = keyed.iter().any(|(_, e)| e.level == RiskLevel::Critical);
        let row_count = keyed.len();
        let selected_n = self.selected_risk_keys.len();

        // Detection rule toggles (persisted)
        card_frame_for(p).show(ui, |ui| {
            ui.label(
                RichText::new(s.sec_rules_title)
                    .strong()
                    .size(12.0)
                    .color(p.text_secondary),
            );
            let mut cfg = engine.security.detection_config();
            let mut changed = false;
            ui.horizontal_wrapped(|ui| {
                changed |= ui
                    .checkbox(&mut cfg.rule_first_outbound, s.sec_rule_first_outbound)
                    .changed();
                changed |= ui
                    .checkbox(&mut cfg.rule_multi_target, s.sec_rule_multi_target)
                    .changed();
                changed |= ui
                    .checkbox(&mut cfg.rule_tunnel_ports, s.sec_rule_tunnel_ports)
                    .changed();
                changed |= ui
                    .checkbox(&mut cfg.rule_weak_signature, s.sec_rule_weak_signature)
                    .changed();
                changed |= ui
                    .checkbox(&mut cfg.rule_parent_chain, s.sec_rule_parent_chain)
                    .changed();
            });
            if changed {
                let mut settings = load_geoip_settings();
                settings.detection = cfg.clone();
                save_geoip_settings(&settings);
                engine.security.set_detection_config(cfg);
            }
            let mut notify_on = load_geoip_settings().risk_notify_tray;
            if ui
                .checkbox(&mut notify_on, s.sec_risk_notify)
                .on_hover_text(s.sec_risk_notify_hint)
                .changed()
            {
                let mut settings = load_geoip_settings();
                settings.risk_notify_tray = notify_on;
                save_geoip_settings(&settings);
            }
        });
        ui.add_space(4.0);

        card_frame_for(p).show(ui, |ui| {
            aligned_row(ui, 26.0, |ui| {
                inline_icon(
                    ui,
                    IconKind::Alert,
                    15.0,
                    if has_crit { p.danger } else { p.warning },
                );
                ui.label(
                    RichText::new(format!("{} ({})", s.sec_risky_title, row_count))
                        .strong()
                        .color(if has_crit { p.danger } else { p.text_primary })
                        .size(13.5),
                );
                ui.label(
                    RichText::new(s.sec_live_risk_hint)
                        .color(p.text_muted)
                        .size(11.0),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if !log_empty && ui.button(s.btn_clear).clicked() {
                        clear_log = true;
                    }
                    ui.checkbox(&mut show_medium, s.sec_include_medium);
                });
            });

            if selected_n > 0 {
                ui.add_space(3.0);
                aligned_row(ui, 26.0, |ui| {
                    ui.label(
                        RichText::new(format!("{}: {selected_n}", s.sec_batch_selected))
                            .color(p.accent)
                            .size(11.5),
                    );
                    if ui.button(s.sec_batch_track).clicked() {
                        let items: Vec<(String, String)> = self
                            .selected_risk_keys
                            .iter()
                            .filter_map(|k| self.live_risk_log.get(k))
                            .map(|e| (e.app_path.clone(), e.process_name.clone()))
                            .collect();
                        *pending_sec_act = Some(SecAction::BatchTrack(items));
                    }
                    let batch_block = ui.add_enabled(
                        is_admin,
                        egui::Button::new(RichText::new(s.sec_batch_block).color(p.danger)),
                    );
                    if !is_admin {
                        batch_block.clone().on_hover_text(s.pol_need_admin_edit);
                    }
                    if batch_block.clicked()
                    {
                        let items: Vec<(String, String, String, String)> = self
                            .selected_risk_keys
                            .iter()
                            .filter_map(|k| self.live_risk_log.get(k))
                            .map(|e| {
                                (
                                    e.process_name.clone(),
                                    e.app_path.clone(),
                                    e.remote_ip.clone(),
                                    e.direction.clone(),
                                )
                            })
                            .collect();
                        *pending_sec_act = Some(SecAction::BatchBlock(items));
                    }
                    if ui.button(s.sec_batch_clear).clicked() {
                        let keys: Vec<String> = self.selected_risk_keys.iter().cloned().collect();
                        *pending_sec_act = Some(SecAction::BatchClear(keys));
                    }
                    if ui.button(s.sec_batch_clear_sel).clicked() {
                        self.selected_risk_keys.clear();
                    }
                });
            }

            ui.add_space(4.0);

            if keyed.is_empty() {
                ui.label(RichText::new(s.sec_no_risky).color(p.success).size(12.0));
            } else {
                let table_h = (ui.available_height() - 8.0).max(120.0);
                let table_w = ui.available_width();
                egui::ScrollArea::horizontal()
                    .id_salt("risky_conns_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.set_min_width(table_w);
                        const RISKY_COLS: &[ColSpec] = &[
                            ColSpec::locked(28.0, 24.0),  // check
                            ColSpec::fixed(78.0, 68.0),   // time
                            ColSpec::fixed(76.0, 62.0),   // risk
                            ColSpec::flex(1.2, 110.0),    // process
                            ColSpec::flex(1.2, 115.0),    // remote
                            ColSpec::fixed(140.0, 100.0), // location
                            ColSpec::flex(1.4, 140.0),    // reason
                            ColSpec::fixed(200.0, 160.0), // policy
                        ];
                        flex_table(ui, "risky_conns_table", table_w, RISKY_COLS)
                            .striped(true)
                            .resizable(true)
                            .auto_shrink([false, false])
                            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                            .min_scrolled_height(table_h)
                            .max_scroll_height(table_h)
                            .header(26.0, |mut header| {
                                for h in [
                                    "✓",
                                    s.col_time,
                                    s.col_risk,
                                    s.col_process,
                                    s.col_remote,
                                    s.col_location,
                                    s.sec_col_reason,
                                    s.col_policy,
                                ] {
                                    header.col(|ui| {
                                        centered_header_cell(ui, h, p);
                                    });
                                }
                            })
                            .body(|body| {
                                body.rows(28.0, keyed.len(), |mut row| {
                                    let (key, e) = &keyed[row.index()];
                                    let remote_ep =
                                        format_endpoint(&e.remote_ip, e.remote_port);
                                    let proc_disp = match e.pid {
                                        Some(pid) => format!("{} ({pid})", e.process_name),
                                        None => e.process_name.clone(),
                                    };
                                    let text_col = if e.active {
                                        p.text_primary
                                    } else {
                                        p.text_muted
                                    };
                                    let mut selected = self.selected_risk_keys.contains(key);

                                    row.col(|ui| {
                                        if ui.checkbox(&mut selected, "").changed() {
                                            if selected {
                                                self.selected_risk_keys.insert(key.clone());
                                            } else {
                                                self.selected_risk_keys.remove(key);
                                            }
                                        }
                                    });
                                    row.col(|ui| {
                                        let (clock, hover) = format_log_time(e.first_seen, e.last_seen);
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(clock)
                                                    .monospace()
                                                    .color(if e.active {
                                                        p.text_secondary
                                                    } else {
                                                        p.text_muted
                                                    })
                                                    .size(11.0),
                                            )
                                            .truncate(),
                                        )
                                        .on_hover_text(hover);
                                    });
                                    row.col(|ui| {
                                        let (txt, col) = risk_badge_style(e.level, p, s);
                                        ui.label(
                                            RichText::new(txt).color(col).strong().size(11.0),
                                        );
                                    });
                                    row.col(|ui| {
                                        let lbl = ui.add(
                                            egui::Label::new(
                                                RichText::new(&proc_disp)
                                                    .color(text_col)
                                                    .size(11.5),
                                            )
                                            .truncate(),
                                        );
                                        if !e.app_path.is_empty() {
                                            lbl.on_hover_text(&e.app_path);
                                        }
                                    });
                                    row.col(|ui| {
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(&remote_ep)
                                                    .monospace()
                                                    .color(if e.active { p.rx } else { p.text_muted })
                                                    .size(11.0),
                                            )
                                            .truncate(),
                                        );
                                    });
                                    row.col(|ui| {
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(&e.geo_label)
                                                    .color(p.text_secondary)
                                                    .size(11.0),
                                            )
                                            .truncate(),
                                        );
                                    });
                                    row.col(|ui| {
                                        let rtxt = e.reasons.join(" · ");
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(&rtxt).color(p.warning).size(11.0),
                                            )
                                            .truncate(),
                                        )
                                        .on_hover_text(&rtxt);
                                    });
                                    row.col(|ui| {
                                        ui.spacing_mut().item_spacing.x = 4.0;
                                        if ui
                                            .small_button(
                                                RichText::new(s.sec_btn_track).color(p.accent),
                                            )
                                            .on_hover_text(s.sec_btn_track_hint)
                                            .clicked()
                                        {
                                            *pending_sec_act = Some(SecAction::TrackApp {
                                                app_path: e.app_path.clone(),
                                                process_name: e.process_name.clone(),
                                            });
                                        }
                                        if e.active
                                            && e.proto.starts_with("TCP")
                                            && e.status == "ESTABLISHED"
                                        {
                                            if ui
                                                .small_button(
                                                    RichText::new(s.btn_kill).color(p.warning),
                                                )
                                                .clicked()
                                            {
                                                *pending_sec_act = Some(SecAction::KillTcp {
                                                    local_addr: e.local_addr.clone(),
                                                    local_port: e.local_port,
                                                    remote_addr: e.remote_ip.clone(),
                                                    remote_port: e.remote_port,
                                                });
                                            }
                                        }
                                        let sug = ui.add_enabled(
                                            is_admin,
                                            egui::Button::new(
                                                RichText::new(s.sec_btn_suggest_block)
                                                    .color(p.danger),
                                            )
                                            .small(),
                                        );
                                        sug.clone().on_hover_text(if is_admin {
                                            s.sec_btn_suggest_block_hint
                                        } else {
                                            s.pol_need_admin_edit
                                        });
                                        if sug.clicked() {
                                            *pending_sec_act = Some(SecAction::BlockRule {
                                                process: e.process_name.clone(),
                                                app_path: e.app_path.clone(),
                                                remote_ip: e.remote_ip.clone(),
                                                direction: e.direction.clone(),
                                            });
                                        }
                                        if ui
                                            .small_button(s.sec_btn_trust_app)
                                            .on_hover_text(s.sec_btn_trust_app_hint)
                                            .clicked()
                                        {
                                            *pending_sec_act = Some(SecAction::TrustApp {
                                                app_path: e.app_path.clone(),
                                                process_name: e.process_name.clone(),
                                            });
                                        }
                                        if ui
                                            .small_button(s.sec_btn_trust_ip)
                                            .on_hover_text(s.sec_btn_trust_ip_hint)
                                            .clicked()
                                        {
                                            *pending_sec_act = Some(SecAction::TrustIp {
                                                ip: e.remote_ip.clone(),
                                            });
                                        }
                                        if let Some(pid) = e.pid {
                                            if ui.small_button(s.btn_end_proc).clicked() {
                                                *pending_sec_act = Some(SecAction::TerminatePid(
                                                    pid,
                                                    e.process_name.clone(),
                                                ));
                                            }
                                        }
                                        if !e.app_path.is_empty()
                                            && ui.small_button("Dir").clicked()
                                        {
                                            *pending_sec_act =
                                                Some(SecAction::RevealPath(e.app_path.clone()));
                                        }
                                    });
                                });
                            });
                    });
            }
        });

        self.show_medium_risks = show_medium;
        if clear_log {
            self.live_risk_log.clear();
            self.selected_risk_keys.clear();
        }
    }

    fn draw_watch_mode(
        &mut self,
        ui: &mut egui::Ui,
        live_conns: &[ConnectionInfo],
        sample_seq: u64,
        p: ThemePalette,
        s: &Strings,
        is_admin: bool,
        pending_sec_act: &mut Option<SecAction>,
    ) {
        // Keep the workbench selector aligned with a running session.
        if let Some(ref sess) = self.watch.session {
            if sess.status == WatchStatus::Running {
                self.watch_kind_ui = sess.kind;
            }
        }

        card_frame_for(p).show(ui, |ui| {
            aligned_row(ui, 28.0, |ui| {
                inline_icon(ui, IconKind::Shield, 15.0, p.accent);
                ui.label(
                    RichText::new(s.sec_audit_title)
                        .strong()
                        .color(p.text_primary)
                        .size(13.5),
                );

                let running = self.watch.is_active();
                let baseline_sel = self.watch_kind_ui == WatchKind::BaselineDiff;
                let app_sel = self.watch_kind_ui == WatchKind::AppTrack;
                if ui
                    .add_enabled(
                        !running || baseline_sel,
                        egui::SelectableLabel::new(baseline_sel, s.sec_watch_kind_baseline),
                    )
                    .on_hover_text(s.sec_watch_baseline_hint)
                    .clicked()
                    && !running
                {
                    self.watch_kind_ui = WatchKind::BaselineDiff;
                }
                if ui
                    .add_enabled(
                        !running || app_sel,
                        egui::SelectableLabel::new(app_sel, s.sec_watch_kind_app),
                    )
                    .on_hover_text(s.sec_btn_track_hint)
                    .clicked()
                    && !running
                {
                    self.watch_kind_ui = WatchKind::AppTrack;
                }

                if let Some(ref sess) = self.watch.session {
                    let status_col = if sess.status == WatchStatus::Running {
                        p.success
                    } else {
                        p.text_muted
                    };
                    if sess.status == WatchStatus::Running {
                        let (b_apps, b_pairs) = self.watch.baseline_counts();
                        let badge = match sess.kind {
                            WatchKind::BaselineDiff => format!(
                                "LIVE {} · Base {b_apps}/{b_pairs} · +{}",
                                format_uptime(self.watch.elapsed_secs()),
                                self.watch.endpoint_count()
                            ),
                            WatchKind::AppTrack => format!(
                                "LIVE {} · {} · +{}",
                                format_uptime(self.watch.elapsed_secs()),
                                sess.target_process_name
                                    .as_deref()
                                    .unwrap_or(sess.title.as_str()),
                                self.watch.endpoint_count()
                            ),
                        };
                        pill_badge_for(ui, &badge, status_col, p.mode);
                    } else {
                        pill_badge_for(ui, &sess.title, status_col, p.mode);
                    }
                } else {
                    pill_badge_for(ui, s.sec_audit_idle, p.text_muted, p.mode);
                }

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.checkbox(&mut self.watch_include_private, s.sec_watch_include_private);

                    if self.watch.endpoint_count() > 0 {
                        if ui.button(s.sec_audit_export).clicked() {
                            match self.watch.export_endpoints_csv() {
                                Ok(path) => {
                                    let _ = Command::new("explorer.exe")
                                        .arg(format!("/select,{}", path.display()))
                                        .spawn();
                                    self.toast("CSV exported", false);
                                }
                                Err(e) => self.toast(e, true),
                            }
                        }
                        if ui.button(s.btn_clear).clicked() {
                            self.watch.clear_live();
                        }
                    }

                    if self.watch.is_active() {
                        if ui
                            .button(RichText::new(s.sec_audit_stop).color(p.warning).strong())
                            .clicked()
                        {
                            self.watch.stop();
                        }
                    }
                });
            });

            ui.add_space(2.0);
            match self.watch_kind_ui {
                WatchKind::BaselineDiff => {
                    ui.label(
                        RichText::new(s.sec_watch_guide_baseline)
                            .color(p.text_muted)
                            .size(11.5),
                    );
                    if !self.watch.is_active() {
                        aligned_row(ui, 28.0, |ui| {
                            let start_btn = egui::Button::new(
                                RichText::new(s.sec_audit_start)
                                    .strong()
                                    .color(p.text_on_accent),
                            )
                            .fill(p.accent);
                            if ui
                                .add(start_btn)
                                .on_hover_text(s.sec_watch_baseline_hint)
                                .clicked()
                            {
                                self.watch.start_baseline(
                                    live_conns,
                                    sample_seq,
                                    self.watch_include_private,
                                );
                                self.watch_kind_ui = WatchKind::BaselineDiff;
                            }
                        });
                    }
                }
                WatchKind::AppTrack => {
                    ui.label(
                        RichText::new(s.sec_watch_guide_app)
                            .color(p.text_muted)
                            .size(11.5),
                    );

                    let app_choices = live_app_choices(live_conns);
                    if self.watch_pick_app.is_none() {
                        if let Some((_, path, name)) = app_choices.first() {
                            self.watch_pick_app = Some((path.clone(), name.clone()));
                        }
                    }

                    aligned_row(ui, 28.0, |ui| {
                        ui.label(
                            RichText::new(s.sec_watch_pick_app)
                                .color(p.text_secondary)
                                .size(11.5),
                        );
                        let selected_label = self
                            .watch_pick_app
                            .as_ref()
                            .map(|(_, name)| name.clone())
                            .unwrap_or_else(|| s.sec_watch_pick_none.to_string());
                        egui::ComboBox::from_id_salt("watch_app_pick")
                            .width(280.0)
                            .selected_text(selected_label)
                            .show_ui(ui, |ui| {
                                if app_choices.is_empty() {
                                    ui.label(
                                        RichText::new(s.sec_watch_pick_none)
                                            .color(p.text_muted)
                                            .size(11.0),
                                    );
                                }
                                for (_key, path, name) in &app_choices {
                                    let label = if path.is_empty() {
                                        name.clone()
                                    } else {
                                        format!("{name}  ·  {path}")
                                    };
                                    let is_sel = self.watch_pick_app.as_ref()
                                        == Some(&(path.clone(), name.clone()));
                                    if ui.selectable_label(is_sel, label).clicked() {
                                        self.watch_pick_app =
                                            Some((path.clone(), name.clone()));
                                    }
                                }
                            });

                        let can_track = self.watch_pick_app.is_some() && !self.watch.is_active();
                        let track_btn = egui::Button::new(
                            RichText::new(s.sec_watch_track_app)
                                .strong()
                                .color(if can_track {
                                    p.text_on_accent
                                } else {
                                    p.text_muted
                                }),
                        )
                        .fill(if can_track { p.accent } else { p.bg_panel });
                        if ui
                            .add_enabled(can_track, track_btn)
                            .on_hover_text(s.sec_btn_track_hint)
                            .clicked()
                        {
                            if let Some((path, name)) = self.watch_pick_app.clone() {
                                *pending_sec_act = Some(SecAction::TrackApp {
                                    app_path: path,
                                    process_name: name,
                                });
                            }
                        }
                    });
                }
            }
            ui.add_space(4.0);

            let avail = ui.available_height().max(200.0);
            let table_h = (avail - 8.0).max(120.0);

            let endpoints = self
                .watch
                .sorted_endpoints()
                .into_iter()
                .cloned()
                .collect::<Vec<_>>();

            if endpoints.is_empty() && !self.watch.is_active() {
                let empty = match self.watch_kind_ui {
                    WatchKind::BaselineDiff => s.sec_watch_empty_baseline,
                    WatchKind::AppTrack => s.sec_watch_empty_app,
                };
                ui.label(RichText::new(empty).color(p.text_muted).size(12.0));
            } else if endpoints.is_empty() {
                ui.label(
                    RichText::new(s.sec_watch_waiting)
                        .color(p.text_secondary)
                        .size(12.0),
                );
            } else {
                let table_w = ui.available_width();
                egui::ScrollArea::horizontal()
                    .id_salt("watch_endpoints_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.set_min_width(table_w);
                        const WATCH_EP_COLS: &[ColSpec] = &[
                            ColSpec::fixed(74.0, 58.0),   // risk
                            ColSpec::fixed(74.0, 60.0),   // diff
                            ColSpec::flex(1.2, 110.0),    // process
                            ColSpec::flex(1.2, 110.0),    // remote
                            ColSpec::fixed(140.0, 100.0), // location
                            ColSpec::fixed(130.0, 90.0),  // isp
                            ColSpec::fixed(56.0, 46.0),   // count
                            ColSpec::flex(1.3, 120.0),    // reason
                            ColSpec::fixed(180.0, 145.0), // policy
                        ];
                        flex_table(ui, "watch_endpoints_table", table_w, WATCH_EP_COLS)
                            .striped(true)
                            .resizable(true)
                            .auto_shrink([false, false])
                            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                            .min_scrolled_height(table_h)
                            .max_scroll_height(table_h)
                            .header(26.0, |mut header| {
                                for h in [
                                    s.col_risk,
                                    "Diff",
                                    s.col_process,
                                    s.col_remote,
                                    s.col_location,
                                    s.col_isp,
                                    "#",
                                    "Reason",
                                    s.col_policy,
                                ] {
                                    header.col(|ui| {
                                        centered_header_cell(ui, h, p);
                                    });
                                }
                            })
                            .body(|body| {
                                body.rows(25.0, endpoints.len(), |mut row| {
                                    let ev = &endpoints[row.index()];
                                    row.col(|ui| {
                                        let (txt, col) =
                                            risk_badge_style(ev.peak_risk_level, p, s);
                                        ui.label(
                                            RichText::new(txt).color(col).strong().size(11.0),
                                        );
                                    });
                                    row.col(|ui| {
                                        if ev.is_new_process {
                                            ui.label(
                                                RichText::new("NEW APP")
                                                    .color(p.violet)
                                                    .strong()
                                                    .size(10.5),
                                            );
                                        } else if ev.is_new_endpoint {
                                            ui.label(
                                                RichText::new("NEW IP")
                                                    .color(p.accent)
                                                    .size(10.5),
                                            );
                                        } else {
                                            ui.label(
                                                RichText::new("TRACK")
                                                    .color(p.text_muted)
                                                    .size(10.5),
                                            );
                                        }
                                    });
                                    row.col(|ui| {
                                        let sig_tag = match ev.signature {
                                            SignatureStatus::Signed => " [OK]",
                                            SignatureStatus::Unsigned => " [UNSIGNED]",
                                            SignatureStatus::Unknown => "",
                                        };
                                        let col = if ev.signature == SignatureStatus::Unsigned {
                                            p.warning
                                        } else {
                                            p.text_primary
                                        };
                                        let lbl = ui.add(
                                            egui::Label::new(
                                                RichText::new(format!(
                                                    "{}{sig_tag}",
                                                    ev.process_name
                                                ))
                                                .color(col)
                                                .size(11.5),
                                            )
                                            .truncate(),
                                        );
                                        if !ev.app_path.is_empty() {
                                            lbl.on_hover_text(&ev.app_path);
                                        }
                                    });
                                    row.col(|ui| {
                                        let ports_s: String = ev
                                            .ports
                                            .iter()
                                            .take(3)
                                            .map(|pt| pt.to_string())
                                            .collect::<Vec<_>>()
                                            .join(",");
                                        let ep = if ports_s.is_empty() {
                                            ev.remote_ip.clone()
                                        } else {
                                            format!("{}:{ports_s}", ev.remote_ip)
                                        };
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(ep).monospace().color(p.rx).size(11.0),
                                            )
                                            .truncate(),
                                        );
                                    });
                                    row.col(|ui| {
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(&ev.geo_label)
                                                    .color(p.text_secondary)
                                                    .size(11.0),
                                            )
                                            .truncate(),
                                        );
                                    });
                                    row.col(|ui| {
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(&ev.isp)
                                                    .color(p.text_muted)
                                                    .size(10.5),
                                            )
                                            .truncate(),
                                        );
                                    });
                                    row.col(|ui| {
                                        ui.label(
                                            RichText::new(format!("{}x", ev.sample_hits))
                                                .monospace()
                                                .color(if ev.sample_hits >= 10 {
                                                    p.warning
                                                } else {
                                                    p.text_muted
                                                })
                                                .size(11.0),
                                        );
                                    });
                                    row.col(|ui| {
                                        let reason_txt = if ev.reasons.is_empty() {
                                            "-".into()
                                        } else {
                                            ev.reasons.join(" · ")
                                        };
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(&reason_txt)
                                                    .color(p.text_secondary)
                                                    .size(11.0),
                                            )
                                            .truncate(),
                                        )
                                        .on_hover_text(&reason_txt);
                                    });
                                    row.col(|ui| {
                                        ui.spacing_mut().item_spacing.x = 4.0;
                                        let deny = ui.add_enabled(
                                            is_admin,
                                            egui::Button::new(
                                                RichText::new(s.btn_deny).color(p.danger),
                                            )
                                            .small(),
                                        );
                                        if !is_admin {
                                            deny.clone().on_hover_text(s.pol_need_admin_edit);
                                        }
                                        if deny.clicked() {
                                            *pending_sec_act = Some(SecAction::BlockRule {
                                                process: ev.process_name.clone(),
                                                app_path: ev.app_path.clone(),
                                                remote_ip: ev.remote_ip.clone(),
                                                direction: ev.direction.clone(),
                                            });
                                        }
                                        if !ev.app_path.is_empty()
                                            && ui.small_button("Dir").clicked()
                                        {
                                            *pending_sec_act =
                                                Some(SecAction::RevealPath(ev.app_path.clone()));
                                        }
                                        if let Some(pid) = ev.pid {
                                            if ui
                                                .small_button(
                                                    RichText::new(s.btn_end_proc).color(p.warning),
                                                )
                                                .clicked()
                                            {
                                                *pending_sec_act = Some(SecAction::TerminatePid(
                                                    pid,
                                                    ev.process_name.clone(),
                                                ));
                                            }
                                        }
                                    });
                                });
                            });
                    });
            }
        });
    }
}

enum SecAction {
    RevealPath(String),
    BlockRule {
        process: String,
        app_path: String,
        remote_ip: String,
        direction: String,
    },
    KillTcp {
        local_addr: String,
        local_port: Option<u16>,
        remote_addr: String,
        remote_port: Option<u16>,
    },
    TerminatePid(u32, String),
    TrackApp {
        app_path: String,
        process_name: String,
    },
    TrustApp {
        app_path: String,
        process_name: String,
    },
    TrustIp {
        ip: String,
    },
    BatchTrack(Vec<(String, String)>),
    BatchBlock(Vec<(String, String, String, String)>),
    BatchClear(Vec<String>),
}

/// Unique live apps as (app_key, app_path, process_name), sorted by process name.
fn live_app_choices(conns: &[ConnectionInfo]) -> Vec<(String, String, String)> {
    use std::collections::BTreeMap;
    let mut map: BTreeMap<String, (String, String)> = BTreeMap::new();
    for c in conns {
        if c.direction != "OUT" && c.direction != "IN" {
            continue;
        }
        let key = crate::watch::app_key_of(c);
        if key.is_empty() {
            continue;
        }
        map.entry(key).or_insert_with(|| (c.app_path.clone(), c.process_name.clone()));
    }
    let mut out: Vec<(String, String, String)> = map
        .into_iter()
        .map(|(k, (path, name))| (k, path, name))
        .collect();
    out.sort_by(|a, b| {
        a.2.to_ascii_lowercase()
            .cmp(&b.2.to_ascii_lowercase())
            .then_with(|| a.1.to_ascii_lowercase().cmp(&b.1.to_ascii_lowercase()))
    });
    out
}

pub fn risk_badge_style(level: RiskLevel, p: ThemePalette, s: &Strings) -> (&'static str, Color32) {
    match level {
        RiskLevel::Critical => (s.risk_critical, p.danger),
        RiskLevel::High => (s.risk_high, p.orange),
        RiskLevel::Medium => (s.risk_medium, p.warning),
        RiskLevel::Safe => (s.risk_safe, p.success),
    }
}

fn format_log_time(first_seen: f64, last_seen: f64) -> (String, String) {
    let fmt = |ts: f64| -> String {
        chrono::DateTime::from_timestamp(ts as i64, 0)
            .map(|dt| {
                dt.with_timezone(&Local)
                    .format("%H:%M:%S")
                    .to_string()
            })
            .unwrap_or_else(|| "--:--:--".into())
    };
    let fmt_full = |ts: f64| -> String {
        chrono::DateTime::from_timestamp(ts as i64, 0)
            .map(|dt| {
                dt.with_timezone(&Local)
                    .format("%Y-%m-%d %H:%M:%S")
                    .to_string()
            })
            .unwrap_or_else(|| "-".into())
    };
    let clock = fmt(first_seen);
    let hover = if (last_seen - first_seen).abs() < 0.5 {
        format!("first/last: {}", fmt_full(first_seen))
    } else {
        format!(
            "first: {}\nlast: {}",
            fmt_full(first_seen),
            fmt_full(last_seen)
        )
    };
    (clock, hover)
}
