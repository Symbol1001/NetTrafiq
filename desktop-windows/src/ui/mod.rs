//! Main native Windows GPU application shell (`eframe::App`).
//! Implements an App Shell layout (Left Navigation Sidebar + Top Status Bar + KPI Accent Cards)
//! with runtime Light/Dark semantic themes and 4-language (zh-TW / zh-CN / en / ja) i18n.

pub mod connections;
pub mod elevation_view;
pub mod floating_bar;
pub mod format;
pub mod history;
pub mod i18n;
pub mod icons;
pub mod interfaces;
pub mod policy_view;
pub mod security_view;
pub mod table_layout;
pub mod theme;
pub mod waveform;
pub mod world_map;

use crate::api::{DesktopEngine, GeoSnapshot, LiveUiFrame, APP_VERSION};
use crate::control::SharedAppControl;
use crate::geoip::{geoip_dir, normalize_ip};
use crate::geoip_download::{
    load_geoip_settings, save_geoip_settings, DownloadPhase, GeoDownloadTask, GeoIpSettings,
};
use crate::security::{threat_intel_dir, IntelUpdatePhase, RiskLevel, TrustAllowlist};
use crate::storage::{app_data_dir, AppTrafficSummary};
use crate::tray::SystemTrayManager;
use crate::public_ip::{PublicIpPhase, PublicIpTask};
use crate::update_check::{
    now_epoch_secs, UpdateCheckTask, UpdatePhase, UPDATE_REMINDER_SECS, RELEASES_LATEST_PAGE,
};
use crate::ui::connections::{ConnectionsUiAction, ConnectionsViewState};
use crate::ui::floating_bar::register_floating_bar_viewport;
use crate::ui::format::{
    configure_fonts, format_bytes, format_endpoint, format_rate, format_rate_compact,
    format_uptime, RateUnit,
};
use crate::ui::elevation_view::ElevationViewState;
use crate::ui::history::HistoryViewState;
use crate::ui::i18n::{tr, Language, Strings};
use crate::ui::icons::{paint_icon, IconKind};
use crate::ui::interfaces::InterfacesViewState;
use crate::ui::policy_view::PolicyViewState;
use crate::ui::security_view::{SecurityUiAction, SecurityViewState};
use crate::ui::theme::{
    aligned_row, apply_theme, card_frame_for, palette, pill_badge_for, ThemeMode, ThemePalette,
};
use crate::ui::waveform::draw_waveform;
use crate::ui::world_map::WorldMapWidget;
use crate::{APP_NAME, APP_SUBTITLE};
use chrono::Local;
use eframe::egui::{self, Color32, CornerRadius, Pos2, Rect, RichText, Stroke, Vec2, ViewportCommand};
use std::collections::HashSet;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MainTab {
    Overview,
    Connections,
    Security,
    Interfaces,
    History,
    Policy,
    Elevation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OverviewRightPanel {
    Regions,
    TopApps,
}

pub struct NetTrafiqApp {
    control: Arc<SharedAppControl>,
    tray: Option<SystemTrayManager>,
    active_tab: MainTab,
    cached_frame: LiveUiFrame,
    cached_geo: GeoSnapshot,
    last_sample_seq: u64,
    overview_right_panel: OverviewRightPanel,
    cached_top_apps_today: Vec<AppTrafficSummary>,
    last_top_apps_refresh: Option<Instant>,
    world_map: WorldMapWidget,
    connections_view: ConnectionsViewState,
    security_view: SecurityViewState,
    interfaces_view: InterfacesViewState,
    history_view: HistoryViewState,
    policy_view: PolicyViewState,
    elevation_view: ElevationViewState,
    show_about_modal: bool,
    show_downloads_modal: bool,
    show_origin_modal: bool,
    show_geoip_modal: bool,
    show_update_modal: bool,
    update_check: UpdateCheckTask,
    /// True when the user explicitly opened the update UI (always show result).
    update_check_manual: bool,
    update_auto_started: bool,
    public_ip: PublicIpTask,
    geo_downloader: GeoDownloadTask,
    geo_download_synced: bool,
    geoip_settings: GeoIpSettings,
    last_periodic_check: Instant,
    applied_theme: ThemeMode,
    origin_country_input: String,
    origin_city_input: String,
    origin_lat_input: String,
    origin_lon_input: String,
    start_minimized_pending: bool,
    autostart_enabled: bool,
    status_toast: Option<(String, Instant)>,
}

impl NetTrafiqApp {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        engine: Arc<DesktopEngine>,
        start_minimized: bool,
    ) -> Self {
        let mut geoip_settings = load_geoip_settings();
        let initial_theme = if geoip_settings.follow_system_theme {
            let sys = ThemeMode::from_system();
            geoip_settings.theme = sys;
            sys
        } else {
            geoip_settings.theme
        };
        let initial_lang = geoip_settings.language;

        configure_fonts(&cc.egui_ctx);
        apply_theme(&cc.egui_ctx, initial_theme);

        let control = SharedAppControl::new(
            Arc::clone(&engine),
            cc.egui_ctx.clone(),
            initial_theme,
            initial_lang,
        );

        let tray = match SystemTrayManager::init(Arc::clone(&control)) {
            Ok(t) => Some(t),
            Err(err) => {
                eprintln!("[nettrafiq] system tray unavailable: {err}");
                None
            }
        };

        let cached_frame = engine.ui_frame();
        let last_sample_seq = cached_frame.sample_seq;
        let cached_geo = engine.geo_snapshot();
        let mut world_map = WorldMapWidget::default();
        if cached_geo.origin.resolved {
            world_map.ensure_origin_centered(cached_geo.origin.lon, cached_geo.origin.lat);
        }

        let origin_now = cached_geo.origin.clone();
        let missing_geoip = !cached_geo.db_status.city_loaded;
        let intel_st0 = engine.security.intel_status();
        let missing_intel = intel_st0.ip_count == 0 && intel_st0.cidr_count == 0;
        let geo_downloader = GeoDownloadTask::new();

        // Never silent-download. Opt-in flags only open the offline-DB reminder modal so the
        // user can choose whether to fetch (zero outbound unless they click Download / Update).
        let geo_due = !missing_geoip
            && geoip_settings.auto_update_geoip
            && cached_geo.db_status.update_recommended;
        let intel_due = geoip_settings.auto_update_intel
            && engine
                .security
                .needs_update(geoip_settings.intel_update_interval_days);
        let prompt_offline = !start_minimized && (missing_geoip || missing_intel || geo_due || intel_due);
        if start_minimized {
            control.main_visible.store(false, Ordering::SeqCst);
            engine.risk_notify.set_main_visible(false);
        }
        let autostart_enabled = crate::autostart::is_autostart_enabled();

        apply_security_settings(&engine, &geoip_settings);

        Self {
            control,
            tray,
            active_tab: MainTab::Overview,
            cached_frame,
            cached_geo,
            last_sample_seq,
            overview_right_panel: OverviewRightPanel::Regions,
            cached_top_apps_today: Vec::new(),
            last_top_apps_refresh: None,
            world_map,
            connections_view: ConnectionsViewState::default(),
            security_view: SecurityViewState::default(),
            interfaces_view: InterfacesViewState::default(),
            history_view: HistoryViewState::default(),
            policy_view: PolicyViewState::default(),
            elevation_view: ElevationViewState::default(),
            show_about_modal: false,
            show_downloads_modal: false,
            show_origin_modal: false,
            show_geoip_modal: prompt_offline,
            show_update_modal: false,
            update_check: UpdateCheckTask::new(),
            update_check_manual: false,
            update_auto_started: false,
            public_ip: PublicIpTask::new(),
            geo_downloader,
            geo_download_synced: false,
            geoip_settings,
            last_periodic_check: Instant::now(),
            applied_theme: initial_theme,
            origin_country_input: origin_now.country,
            origin_city_input: origin_now.city,
            origin_lat_input: format!("{:.4}", origin_now.lat.unwrap_or(25.033)),
            origin_lon_input: format!("{:.4}", origin_now.lon.unwrap_or(121.5654)),
            start_minimized_pending: start_minimized,
            autostart_enabled,
            status_toast: None,
        }
    }

    fn set_theme(&mut self, ctx: &egui::Context, mode: ThemeMode) {
        self.geoip_settings.follow_system_theme = false;
        if self.geoip_settings.theme != mode || self.applied_theme != mode {
            self.geoip_settings.theme = mode;
            self.applied_theme = mode;
            apply_theme(ctx, mode);
            self.control.set_theme(mode);
            save_geoip_settings(&self.geoip_settings);
        }
    }

    fn set_language(&mut self, lang: Language) {
        if self.geoip_settings.language != lang {
            self.geoip_settings.language = lang;
            self.control.set_lang(lang);
            save_geoip_settings(&self.geoip_settings);
        }
    }

    fn set_toast(&mut self, msg: impl Into<String>) {
        self.status_toast = Some((msg.into(), Instant::now()));
    }

    fn export_connections_csv(&mut self) {
        let Some(snap) = &self.cached_frame.latest else {
            self.set_toast("No active connections to export");
            return;
        };
        let export_dir = app_data_dir().join("exports");
        if let Err(err) = std::fs::create_dir_all(&export_dir) {
            self.set_toast(format!("Failed to create export dir: {err}"));
            return;
        }
        let filename = format!(
            "nettrafiq-connections-{}.csv",
            Local::now().format("%Y%m%d-%H%M%S")
        );
        let path = export_dir.join(filename);
        let mut out = String::from(
            "\u{feff}Direction,Protocol,Status,Process,PID,Local,Remote,Domain,Location,ISP,Executable\r\n",
        );
        for c in &snap.connections {
            let rip = normalize_ip(&c.remote_addr);
            let geo_info = self.cached_geo.ip_map.get(&rip);
            let domain = self
                .cached_geo
                .domain_map
                .get(&rip)
                .map(String::as_str)
                .unwrap_or("");
            let loc = geo_info.map(|g| g.label.as_str()).unwrap_or("-");
            let isp = geo_info.map(|g| g.isp.as_str()).unwrap_or("-");
            let local_ep = format_endpoint(&c.local_addr, c.local_port);
            let remote_ep = format_endpoint(&c.remote_addr, c.remote_port);
            let pid_s = c.pid.map(|p| p.to_string()).unwrap_or_default();
            let row = [
                c.direction.as_str(),
                c.proto.as_str(),
                c.status.as_str(),
                c.process_name.as_str(),
                pid_s.as_str(),
                local_ep.as_str(),
                remote_ep.as_str(),
                domain,
                loc,
                isp,
                c.app_path.as_str(),
            ];
            for (i, cell) in row.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                let escaped = cell.replace('"', "\"\"");
                out.push('"');
                out.push_str(&escaped);
                out.push('"');
            }
            out.push_str("\r\n");
        }
        match std::fs::write(&path, out.as_bytes()) {
            Ok(()) => {
                let arg = format!("/select,{}", path.display());
                let _ = Command::new("explorer.exe").arg(arg).spawn();
                self.set_toast(format!("CSV exported ({} rows)", snap.connections.len()));
            }
            Err(err) => {
                self.set_toast(format!("CSV export failed: {err}"));
            }
        }
    }

    fn handle_shortcuts(&mut self, ctx: &egui::Context) {
        if ctx.wants_keyboard_input() {
            return;
        }
        let (ctrl_1, ctrl_2, ctrl_3, ctrl_4, ctrl_5, ctrl_6, ctrl_7, ctrl_h, ctrl_q) =
            ctx.input(|i| {
                let m = i.modifiers.ctrl || i.modifiers.command;
                (
                    m && i.key_pressed(egui::Key::Num1),
                    m && i.key_pressed(egui::Key::Num2),
                    m && i.key_pressed(egui::Key::Num3),
                    m && i.key_pressed(egui::Key::Num4),
                    m && i.key_pressed(egui::Key::Num5),
                    m && i.key_pressed(egui::Key::Num6),
                    m && i.key_pressed(egui::Key::Num7),
                    m && i.key_pressed(egui::Key::H),
                    m && i.key_pressed(egui::Key::Q),
                )
            });
        // Match sidebar top→bottom: Monitor then Defense.
        if ctrl_1 {
            self.active_tab = MainTab::Overview;
        } else if ctrl_2 {
            self.active_tab = MainTab::Connections;
        } else if ctrl_3 {
            self.active_tab = MainTab::Interfaces;
        } else if ctrl_4 {
            self.active_tab = MainTab::History;
        } else if ctrl_5 {
            self.active_tab = MainTab::Elevation;
        } else if ctrl_6 {
            self.active_tab = MainTab::Security;
        } else if ctrl_7 {
            self.active_tab = MainTab::Policy;
        } else if ctrl_h && self.tray.is_some() {
            self.control.hide_main_window();
        } else if ctrl_q {
            self.control.quit_app();
        }
    }

    fn draw_menu_bar(&mut self, ctx: &egui::Context, ui: &mut egui::Ui, s: &Strings) {
        egui::menu::bar(ui, |ui| {
            ui.spacing_mut().button_padding = Vec2::new(8.0, 3.0);

            // File
            ui.menu_button(s.menu_file, |ui| {
                ui.set_min_width(230.0);
                if ui.button(s.menu_export_csv).clicked() {
                    self.export_connections_csv();
                    ui.close_menu();
                }
                if ui.button(s.menu_open_data_dir).clicked() {
                    let dir = app_data_dir();
                    let _ = std::fs::create_dir_all(&dir);
                    let _ = Command::new("explorer.exe").arg(&dir).spawn();
                    self.set_toast(format!("{}", dir.display()));
                    ui.close_menu();
                }
                ui.separator();
                if self.tray.is_some() && ui.button(s.menu_hide_tray).clicked() {
                    self.control.hide_main_window();
                    ui.close_menu();
                }
                if ui.button(s.menu_quit).clicked() {
                    self.control.quit_app();
                    ui.close_menu();
                }
            });

            // Edit
            ui.menu_button(s.menu_edit, |ui| {
                ui.set_min_width(230.0);
                if ui.button(s.menu_copy_summary).clicked() {
                    let unit = self.control.rate_unit();
                    let summary = if let Some(snap) = &self.cached_frame.latest {
                        format!(
                            "Hostname: {} ({}) | OS: {} | RX: {} | TX: {} | Connections: {}",
                            snap.hostname,
                            snap.primary_ip(),
                            snap.os_info,
                            format_rate(snap.aggregate.rx_rate, unit),
                            format_rate(snap.aggregate.tx_rate, unit),
                            snap.connections.len()
                        )
                    } else {
                        "NetTrafiq: waiting for telemetry".into()
                    };
                    ctx.copy_text(summary);
                    self.set_toast(s.menu_copy_summary);
                    ui.close_menu();
                }
                if let Some(url) = self.control.engine.http_url() {
                    if ui.button(s.menu_copy_api).clicked() {
                        ctx.copy_text(format!("{url}/api/v1/health"));
                        self.set_toast(s.menu_copy_api);
                        ui.close_menu();
                    }
                }
                ui.separator();
                let freeze_lbl = if self.connections_view.freeze {
                    s.menu_unfreeze_toggle
                } else {
                    s.menu_freeze_toggle
                };
                if ui.button(freeze_lbl).clicked() {
                    self.connections_view.freeze = !self.connections_view.freeze;
                    if self.connections_view.freeze {
                        self.connections_view.frozen_snapshot = self
                            .cached_frame
                            .latest
                            .as_ref()
                            .map(|snap| snap.connections.clone())
                            .unwrap_or_default();
                    } else {
                        self.connections_view.frozen_snapshot.clear();
                    }
                    ui.close_menu();
                }
                if ui.button(s.menu_clear_filters).clicked() {
                    self.connections_view.status_filter = "ALL".into();
                    self.connections_view.dir_filter = "ALL".into();
                    self.connections_view.public_only = false;
                    self.connections_view.risky_only = false;
                    self.connections_view.clear_geo_filter();
                    self.connections_view.search.clear();
                    self.set_toast(s.menu_clear_filters);
                    ui.close_menu();
                }
                if ui.button(s.menu_mark_alerts_read).clicked() {
                    self.control.engine.dismiss_alerts();
                    self.set_toast(s.menu_mark_alerts_read);
                    ui.close_menu();
                }
            });

            // View
            ui.menu_button(s.menu_view, |ui| {
                ui.set_min_width(250.0);
                for (tab, label, key) in [
                    (MainTab::Overview, s.nav_overview, "Ctrl+1"),
                    (MainTab::Connections, s.nav_connections, "Ctrl+2"),
                    (MainTab::Interfaces, s.nav_interfaces, "Ctrl+3"),
                    (MainTab::History, s.nav_history, "Ctrl+4"),
                    (MainTab::Elevation, s.nav_elevation, "Ctrl+5"),
                    (MainTab::Security, s.nav_security, "Ctrl+6"),
                    (MainTab::Policy, s.nav_policy, "Ctrl+7"),
                ] {
                    if ui
                        .selectable_label(self.active_tab == tab, format!("{label}    {key}"))
                        .clicked()
                    {
                        self.active_tab = tab;
                        ui.close_menu();
                    }
                }
                ui.separator();

                // Theme submenu
                ui.menu_button(s.menu_theme, |ui| {
                    let follow = self.geoip_settings.follow_system_theme;
                    let cur_theme = self.geoip_settings.theme;
                    if ui
                        .selectable_label(follow, s.menu_theme_system)
                        .clicked()
                    {
                        self.geoip_settings.follow_system_theme = true;
                        let sys = ThemeMode::from_system();
                        self.geoip_settings.theme = sys;
                        self.applied_theme = sys;
                        apply_theme(ctx, sys);
                        self.control.set_theme(sys);
                        save_geoip_settings(&self.geoip_settings);
                        ui.close_menu();
                    }
                    if ui
                        .selectable_label(!follow && cur_theme == ThemeMode::Dark, s.menu_theme_dark)
                        .clicked()
                    {
                        self.set_theme(ctx, ThemeMode::Dark);
                        ui.close_menu();
                    }
                    if ui
                        .selectable_label(!follow && cur_theme == ThemeMode::Light, s.menu_theme_light)
                        .clicked()
                    {
                        self.set_theme(ctx, ThemeMode::Light);
                        ui.close_menu();
                    }
                });
                let mut api_on = self.geoip_settings.enable_local_api;
                if ui.checkbox(&mut api_on, s.menu_enable_local_api).changed() {
                    self.geoip_settings.enable_local_api = api_on;
                    save_geoip_settings(&self.geoip_settings);
                    self.control.engine.set_local_api_enabled(api_on);
                    self.set_toast(if api_on {
                        "Local API enabled (token in %LOCALAPPDATA%\\NetTrafiq\\api_token.txt)"
                    } else {
                        "Local API marked disabled"
                    });
                }

                // Language submenu
                ui.menu_button(s.menu_language, |ui| {
                    let cur_lang = self.geoip_settings.language;
                    for lang in Language::ALL {
                        if ui
                            .selectable_label(cur_lang == lang, lang.display_name())
                            .clicked()
                        {
                            self.set_language(lang);
                            ui.close_menu();
                        }
                    }
                });

                ui.separator();
                let mut float_vis = self.control.is_floating_visible();
                if ui.checkbox(&mut float_vis, s.menu_show_floating).changed() {
                    self.control.set_floating_visible(float_vis);
                    ui.close_menu();
                }
                let mut float_compact = self.control.floating_compact.load(Ordering::Relaxed);
                if ui
                    .checkbox(&mut float_compact, s.menu_floating_compact)
                    .changed()
                {
                    self.control
                        .floating_compact
                        .store(float_compact, Ordering::Relaxed);
                    self.control.request_repaint_visible();
                    ui.close_menu();
                }
                ui.menu_button(s.menu_rate_unit, |ui| {
                    let cur = self.control.rate_unit();
                    if ui
                        .selectable_label(cur == RateUnit::BytesPerSec, "Bytes/s (KB/s, MB/s)")
                        .clicked()
                    {
                        self.control.unit_bits.store(false, Ordering::Relaxed);
                        self.control.request_repaint_visible();
                        ui.close_menu();
                    }
                    if ui
                        .selectable_label(cur == RateUnit::BitsPerSec, "bits/s (Kbps, Mbps)")
                        .clicked()
                    {
                        self.control.unit_bits.store(true, Ordering::Relaxed);
                        self.control.request_repaint_visible();
                        ui.close_menu();
                    }
                });
                ui.separator();
                if ui.button(s.menu_map_global).clicked() {
                    self.active_tab = MainTab::Overview;
                    self.world_map.reset_view_on_origin(
                        self.cached_geo.origin.lon,
                        self.cached_geo.origin.lat,
                    );
                    ui.close_menu();
                }
                if ui.button(s.menu_map_origin).clicked() {
                    self.active_tab = MainTab::Overview;
                    if let (Some(lon), Some(lat)) =
                        (self.cached_geo.origin.lon, self.cached_geo.origin.lat)
                    {
                        self.world_map.focus_lon_lat(lon, lat, 2.8);
                    }
                    ui.close_menu();
                }
            });

            // Tools
            ui.menu_button(s.menu_tools, |ui| {
                ui.set_min_width(245.0);
                let pause_lbl = if self.control.is_paused() {
                    s.menu_resume_capture
                } else {
                    s.menu_pause_capture
                };
                if ui.button(pause_lbl).clicked() {
                    self.control.toggle_paused();
                    ui.close_menu();
                }
                if ui.button(s.menu_flush_sqlite).clicked() {
                    self.control.engine.store.flush();
                    self.set_toast("traffic.db flushed");
                    ui.close_menu();
                }
                let mut auto_on = self.autostart_enabled;
                if ui.checkbox(&mut auto_on, s.menu_autostart_tray).changed() {
                    match crate::autostart::set_autostart_enabled(auto_on) {
                        Ok(()) => {
                            self.autostart_enabled = auto_on;
                            self.set_toast(if auto_on {
                                s.autostart_enabled_toast
                            } else {
                                s.autostart_disabled_toast
                            });
                        }
                        Err(err) => {
                            self.set_toast(err);
                        }
                    }
                    ui.close_menu();
                }
                ui.separator();
                if ui.button(s.menu_geoip_update).clicked() {
                    self.open_offline_downloads_modal();
                    ui.close_menu();
                }
                if ui
                    .checkbox(&mut self.geoip_settings.auto_update_geoip, s.menu_geoip_auto)
                    .changed()
                {
                    save_geoip_settings(&self.geoip_settings);
                    ui.close_menu();
                }
                if ui
                    .checkbox(&mut self.geoip_settings.auto_update_intel, s.offline_intel_auto)
                    .changed()
                {
                    save_geoip_settings(&self.geoip_settings);
                    ui.close_menu();
                }
                if ui.button(s.menu_geoip_folder).clicked() {
                    let dir = geoip_dir();
                    let _ = std::fs::create_dir_all(&dir);
                    let _ = Command::new("explorer.exe").arg(&dir).spawn();
                    self.set_toast(format!("{}", dir.display()));
                    ui.close_menu();
                }
                if ui.button(s.sec_intel_folder).clicked() {
                    let dir = threat_intel_dir();
                    let _ = std::fs::create_dir_all(&dir);
                    let _ = Command::new("explorer.exe").arg(&dir).spawn();
                    self.set_toast(format!("{}", dir.display()));
                    ui.close_menu();
                }
                if ui.button(s.menu_geoip_reload).clicked() {
                    let st = self.control.engine.geoip.reload();
                    let _ = self.control.engine.security.reload_intel();
                    self.cached_geo = self.control.engine.geo_snapshot();
                    if st.city_loaded {
                        let name = st.city_db_type.unwrap_or_else(|| "MMDB".into());
                        self.set_toast(format!("GeoIP & Threat IP reloaded ({name})"));
                    } else {
                        self.set_toast("Threat IP reloaded (no .mmdb in geoip dir)");
                    }
                    ui.close_menu();
                }
                if ui.button(s.menu_set_origin).clicked() {
                    let o = self.control.engine.geoip.get_origin();
                    self.origin_country_input = o.country;
                    self.origin_city_input = o.city;
                    self.origin_lat_input = format!("{:.4}", o.lat.unwrap_or(25.033));
                    self.origin_lon_input = format!("{:.4}", o.lon.unwrap_or(121.5654));
                    self.show_origin_modal = true;
                    ui.close_menu();
                }
                ui.separator();
                if ui.button(s.nav_elevation).clicked() {
                    self.active_tab = MainTab::Elevation;
                    ui.close_menu();
                }
                ui.separator();
                if ui.button(s.menu_resmon).clicked() {
                    let _ = Command::new("perfmon.exe").arg("/res").spawn();
                    ui.close_menu();
                }
                if ui.button(s.menu_net_settings).clicked() {
                    let _ = Command::new("explorer.exe")
                        .arg("ms-settings:network-status")
                        .spawn();
                    ui.close_menu();
                }
                if let Some(url) = self.control.engine.http_url() {
                    if ui.button(s.menu_open_api_browser).clicked() {
                        let _ = Command::new("explorer.exe")
                            .arg(format!("{url}/api/v1/health"))
                            .spawn();
                        ui.close_menu();
                    }
                }
            });

            // Help
            ui.menu_button(s.menu_help, |ui| {
                ui.set_min_width(240.0);
                if ui.button(s.menu_check_update).clicked() {
                    self.begin_update_check(true);
                    ui.close_menu();
                }
                if ui.button(s.menu_downloads_info).clicked() {
                    self.show_downloads_modal = true;
                    ui.close_menu();
                }
                ui.separator();
                if ui.button(s.menu_about).clicked() {
                    self.show_about_modal = true;
                    ui.close_menu();
                }
            });
        });
    }

    fn begin_update_check(&mut self, manual: bool) {
        self.update_check_manual = manual;
        if manual {
            self.show_update_modal = true;
        }
        self.update_check.start();
        self.geoip_settings.last_app_update_check_epoch = Some(now_epoch_secs());
        save_geoip_settings(&self.geoip_settings);
    }

    fn poll_update_check_ui(&mut self) {
        if !self.update_auto_started {
            self.update_auto_started = true;
            if self.geoip_settings.check_app_updates {
                let due = match self.geoip_settings.last_app_update_check_epoch {
                    None => true,
                    Some(ts) => now_epoch_secs().saturating_sub(ts) >= UPDATE_REMINDER_SECS,
                };
                if due {
                    self.begin_update_check(false);
                }
            }
        }

        if self.update_check_manual || self.show_update_modal {
            return;
        }
        let snap = self.update_check.snapshot();
        if snap.phase == UpdatePhase::Available
            && self
                .geoip_settings
                .dismissed_update_tag
                .as_deref()
                != Some(snap.latest.as_str())
        {
            self.show_update_modal = true;
        }
    }

    fn open_release_page(&self, url: &str) {
        let target = if url.trim().is_empty() {
            RELEASES_LATEST_PAGE
        } else {
            url
        };
        let _ = Command::new("explorer.exe").arg(target).spawn();
    }

    fn draw_modal_scrim(&self, ctx: &egui::Context, p: ThemePalette) {
        if !(self.show_about_modal
            || self.show_downloads_modal
            || self.show_origin_modal
            || self.show_geoip_modal
            || self.show_update_modal)
        {
            return;
        }
        let rect = ctx.screen_rect();
        egui::Area::new(egui::Id::new("nettrafiq_modal_scrim"))
            .order(egui::Order::Middle)
            .fixed_pos(rect.min)
            .interactable(true)
            .show(ctx, |ui| {
                let (_, _) = ui.allocate_exact_size(rect.size(), egui::Sense::click());
                ui.painter().rect_filled(rect, 0.0, p.modal_scrim);
            });
    }

    fn draw_about_modal(&mut self, ctx: &egui::Context, p: ThemePalette, s: &Strings) {
        if !self.show_about_modal {
            return;
        }
        let mut open = self.show_about_modal;
        egui::Window::new(s.about_title)
            .order(egui::Order::Foreground)
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .fixed_size(Vec2::new(490.0, 390.0))
            .show(ctx, |ui| {
                aligned_row(ui, 26.0, |ui| {
                    ui.label(RichText::new(APP_NAME).strong().color(p.accent).size(20.0));
                    pill_badge_for(ui, &format!("v{APP_VERSION}"), p.accent, p.mode);
                });
                ui.label(
                    RichText::new(APP_SUBTITLE)
                        .strong()
                        .color(p.text_primary)
                        .size(13.0),
                );
                ui.add_space(4.0);
                ui.label(RichText::new(s.about_desc).color(p.text_secondary).size(12.0));
                ui.add_space(6.0);
                ui.separator();
                ui.add_space(6.0);
                ui.label(
                    RichText::new("• Telemetry: Win32 IP Helper API + Process API (Zero Subprocess)")
                        .color(p.text_secondary)
                        .size(11.5),
                );
                ui.label(
                    RichText::new("• Rendering: egui / eframe Native GPU (Zero WebView2)")
                        .color(p.text_secondary)
                        .size(11.5),
                );
                ui.label(
                    RichText::new("• GeoIP: 100% Offline .mmdb (Zero Unprompted Outbound Calls)")
                        .color(p.text_secondary)
                        .size(11.5),
                );
                let geo_line = if self.cached_geo.db_status.city_loaded {
                    let dt = self
                        .cached_geo
                        .db_status
                        .city_build_date
                        .as_deref()
                        .map(|d| format!(" ({d})"))
                        .unwrap_or_default();
                    format!(
                        "• GeoIP DB: {}{}{}",
                        self.cached_geo
                            .db_status
                            .city_db_type
                            .as_deref()
                            .unwrap_or("MMDB"),
                        dt,
                        if self.cached_geo.db_status.asn_loaded {
                            " + ASN"
                        } else {
                            ""
                        }
                    )
                } else {
                    format!(
                        "• GeoIP Dir: {} (no .mmdb installed)",
                        self.cached_geo.db_status.geoip_dir
                    )
                };
                ui.label(RichText::new(geo_line).monospace().color(p.text_muted).size(11.0));
                ui.label(
                    RichText::new(format!("• Data Dir: {}", app_data_dir().display()))
                        .monospace()
                        .color(p.text_muted)
                        .size(11.0),
                );
                ui.add_space(8.0);
                ui.label(
                    RichText::new(s.about_shortcuts)
                        .strong()
                        .color(p.text_primary)
                        .size(12.0),
                );
                ui.label(
                    RichText::new("Ctrl+1~7 Switch Views  ·  Ctrl+H Hide to Tray  ·  Ctrl+Q Quit")
                        .monospace()
                        .color(p.text_muted)
                        .size(11.0),
                );
                ui.add_space(8.0);
                ui.separator();
                ui.add_space(6.0);
                ui.label(
                    RichText::new(s.about_attribution)
                        .strong()
                        .color(p.text_primary)
                        .size(12.0),
                );
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 4.0;
                    if ui
                        .link(
                            RichText::new("IP Geolocation by DB-IP")
                                .color(p.accent)
                                .size(11.5),
                        )
                        .on_hover_text("https://db-ip.com")
                        .clicked()
                    {
                        let _ = Command::new("explorer.exe").arg("https://db-ip.com").spawn();
                    }
                    ui.label(
                        RichText::new(
                            "(https://db-ip.com) · CC BY 4.0  |  Map: Natural Earth (Public Domain)",
                        )
                        .color(p.text_muted)
                        .size(11.0),
                    );
                });
                ui.add_space(8.0);
                if ui
                    .checkbox(
                        &mut self.geoip_settings.check_app_updates,
                        s.update_auto_remind,
                    )
                    .changed()
                {
                    save_geoip_settings(&self.geoip_settings);
                }
                ui.add_space(10.0);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button(s.btn_close).clicked() {
                        self.show_about_modal = false;
                    }
                    if ui.button(s.update_check_now).clicked() {
                        self.show_about_modal = false;
                        self.begin_update_check(true);
                    }
                    if ui.button(s.dl_info_title).clicked() {
                        self.show_about_modal = false;
                        self.show_downloads_modal = true;
                    }
                });
            });
        if !open {
            self.show_about_modal = false;
        }
    }

    fn draw_update_modal(&mut self, ctx: &egui::Context, p: ThemePalette, s: &Strings) {
        if !self.show_update_modal {
            return;
        }
        let snap = self.update_check.snapshot();
        let mut open = self.show_update_modal;
        let checking = snap.phase == UpdatePhase::Checking;

        let mut win = egui::Window::new(s.update_title)
            .order(egui::Order::Foreground)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .fixed_size(Vec2::new(460.0, 220.0));
        if !checking {
            win = win.open(&mut open);
        }

        win.show(ctx, |ui| {
            aligned_row(ui, 26.0, |ui| {
                ui.label(
                    RichText::new(format!("v{APP_VERSION}"))
                        .strong()
                        .color(p.text_primary)
                        .size(14.0),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    match snap.phase {
                        UpdatePhase::Checking => {
                            pill_badge_for(ui, s.update_checking, p.accent, p.mode);
                        }
                        UpdatePhase::Available => {
                            pill_badge_for(ui, s.update_available, p.warning, p.mode);
                        }
                        UpdatePhase::UpToDate => {
                            pill_badge_for(ui, s.update_up_to_date, p.success, p.mode);
                        }
                        UpdatePhase::Failed => {
                            pill_badge_for(ui, s.update_failed, p.warning, p.mode);
                        }
                        UpdatePhase::Idle => {}
                    }
                });
            });

            ui.add_space(8.0);
            match snap.phase {
                UpdatePhase::Checking => {
                    ui.label(
                        RichText::new(s.update_checking)
                            .color(p.text_secondary)
                            .size(12.0),
                    );
                    ctx.request_repaint_after(Duration::from_millis(120));
                }
                UpdatePhase::Available => {
                    ui.label(
                        RichText::new(format!("{}  (v{} → v{})", s.update_available, snap.current, snap.latest))
                            .strong()
                            .color(p.text_primary)
                            .size(13.0),
                    );
                    ui.label(
                        RichText::new("GitHub Releases · Symbol1001/NetTrafiq")
                            .color(p.text_muted)
                            .size(11.0),
                    );
                }
                UpdatePhase::UpToDate => {
                    ui.label(
                        RichText::new(format!("{} ({})", s.update_up_to_date, snap.message))
                            .color(p.text_secondary)
                            .size(12.5),
                    );
                }
                UpdatePhase::Failed => {
                    ui.label(
                        RichText::new(format!("{}: {}", s.update_failed, snap.message))
                            .color(p.warning)
                            .size(12.0),
                    );
                }
                UpdatePhase::Idle => {
                    ui.label(
                        RichText::new(s.update_check_now)
                            .color(p.text_secondary)
                            .size(12.0),
                    );
                }
            }

            ui.add_space(6.0);
            if ui
                .checkbox(
                    &mut self.geoip_settings.check_app_updates,
                    s.update_auto_remind,
                )
                .changed()
            {
                save_geoip_settings(&self.geoip_settings);
            }

            ui.add_space(12.0);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .add_enabled(!checking, egui::Button::new(s.btn_close))
                    .clicked()
                {
                    if snap.phase == UpdatePhase::Available && !snap.latest.is_empty() {
                        self.geoip_settings.dismissed_update_tag = Some(snap.latest.clone());
                        save_geoip_settings(&self.geoip_settings);
                    }
                    self.show_update_modal = false;
                    self.update_check.reset();
                }
                if snap.phase == UpdatePhase::Available || snap.phase == UpdatePhase::Failed {
                    if ui.button(s.update_open_release).clicked() {
                        if snap.phase == UpdatePhase::Available && !snap.latest.is_empty() {
                            self.geoip_settings.dismissed_update_tag = Some(snap.latest.clone());
                            save_geoip_settings(&self.geoip_settings);
                        }
                        self.open_release_page(&snap.html_url);
                    }
                }
                if !checking
                    && (snap.phase == UpdatePhase::Idle
                        || snap.phase == UpdatePhase::Failed
                        || snap.phase == UpdatePhase::UpToDate)
                {
                    if ui.button(s.update_check_now).clicked() {
                        self.begin_update_check(true);
                    }
                }
            });
        });

        if !open && !checking {
            if snap.phase == UpdatePhase::Available && !snap.latest.is_empty() {
                self.geoip_settings.dismissed_update_tag = Some(snap.latest.clone());
                save_geoip_settings(&self.geoip_settings);
            }
            self.show_update_modal = false;
            self.update_check.reset();
        }
    }

    fn draw_downloads_modal(&mut self, ctx: &egui::Context, p: ThemePalette, s: &Strings) {
        if !self.show_downloads_modal {
            return;
        }
        let mut open = self.show_downloads_modal;
        let g_dir = geoip_dir();
        let t_dir = threat_intel_dir();

        egui::Window::new(s.dl_info_title)
            .order(egui::Order::Foreground)
            .open(&mut open)
            .collapsible(false)
            .resizable(true)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .default_size(Vec2::new(660.0, 500.0))
            .show(ctx, |ui| {
                ui.label(
                    RichText::new(s.dl_info_subtitle)
                        .color(p.text_primary)
                        .size(12.5),
                );
                ui.add_space(8.0);

                egui::ScrollArea::vertical()
                    .max_height(395.0)
                    .show(ui, |ui| {
                        // Section 1: Offline GeoIP Databases
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(s.dl_info_sec_geoip)
                                    .strong()
                                    .color(p.accent)
                                    .size(12.5),
                            );
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if ui.small_button(s.dl_info_open_folder).clicked() {
                                    let _ = std::fs::create_dir_all(&g_dir);
                                    let _ = Command::new("explorer.exe").arg(&g_dir).spawn();
                                }
                            });
                        });
                        ui.label(
                            RichText::new(format!("Dir: {}", g_dir.display()))
                                .monospace()
                                .color(p.text_muted)
                                .size(10.5),
                        );
                        ui.add_space(4.0);

                        for (name, file, url, desc) in [
                            (
                                "DB-IP City Lite (CC BY 4.0)",
                                "dbip-city-lite.mmdb",
                                "https://download.db-ip.com/free/dbip-city-lite-{YYYY-MM}.mmdb.gz",
                                "Country / City / Lat-Lon coordinates for offline world map & connection geo lookup",
                            ),
                            (
                                "DB-IP ASN Lite (CC BY 4.0)",
                                "dbip-asn-lite.mmdb",
                                "https://download.db-ip.com/free/dbip-asn-lite-{YYYY-MM}.mmdb.gz",
                                "ISP & ASN organization name lookup for remote IPs",
                            ),
                        ] {
                            let full_path = g_dir.join(file);
                            if draw_download_source_row(ui, name, file, url, desc, &full_path, p, s) {
                                ctx.copy_text(url.to_string());
                                self.set_toast(format!("Copied: {url}"));
                            }
                            ui.add_space(4.0);
                        }

                        ui.add_space(8.0);
                        ui.separator();
                        ui.add_space(8.0);

                        // Section 2: Offline C2 / Threat Intel Feeds
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(s.dl_info_sec_intel)
                                    .strong()
                                    .color(p.accent)
                                    .size(12.5),
                            );
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if ui.small_button(s.dl_info_open_folder).clicked() {
                                    let _ = std::fs::create_dir_all(&t_dir);
                                    let _ = Command::new("explorer.exe").arg(&t_dir).spawn();
                                }
                            });
                        });
                        ui.label(
                            RichText::new(format!("Dir: {}", t_dir.display()))
                                .monospace()
                                .color(p.text_muted)
                                .size(10.5),
                        );
                        ui.add_space(4.0);

                        for (name, file, url, desc) in [
                            (
                                "abuse.ch Feodo Tracker C2 Blocklist",
                                "feodo-c2.txt",
                                "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt",
                                "Known botnet & malware Command-and-Control (C2) IP blocklist",
                            ),
                            (
                                "Spamhaus DROP (Don't Route Or Peer)",
                                "spamhaus-drop.txt",
                                "https://www.spamhaus.org/drop/drop.txt",
                                "Hijacked / malicious netblocks (CIDR ranges) operated by cybercrime groups",
                            ),
                            (
                                "Emerging Threats Compromised IPs",
                                "emerging-compromised.txt",
                                "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
                                "Known compromised host IP addresses",
                            ),
                        ] {
                            let full_path = t_dir.join(file);
                            if draw_download_source_row(ui, name, file, url, desc, &full_path, p, s) {
                                ctx.copy_text(url.to_string());
                                self.set_toast(format!("Copied: {url}"));
                            }
                            ui.add_space(4.0);
                        }

                        ui.add_space(6.0);
                        egui::Frame::new()
                            .fill(Color32::from_rgba_unmultiplied(
                                p.success.r(),
                                p.success.g(),
                                p.success.b(),
                                if p.mode.is_dark() { 20 } else { 14 },
                            ))
                            .stroke(Stroke::new(
                                1.0_f32,
                                Color32::from_rgba_unmultiplied(
                                    p.success.r(),
                                    p.success.g(),
                                    p.success.b(),
                                    110,
                                ),
                            ))
                            .corner_radius(CornerRadius::same(7))
                            .inner_margin(egui::Margin::symmetric(10, 7))
                            .show(ui, |ui| {
                                ui.label(
                                    RichText::new(s.dl_info_zero_telemetry)
                                        .color(p.success)
                                        .size(11.5)
                                        .strong(),
                                );
                            });
                    });

                ui.add_space(8.0);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button(s.btn_close).clicked() {
                        self.show_downloads_modal = false;
                    }
                });
            });
        if !open {
            self.show_downloads_modal = false;
        }
    }

    fn draw_origin_modal(&mut self, ctx: &egui::Context, p: ThemePalette, s: &Strings) {
        if !self.show_origin_modal {
            return;
        }
        let mut open = self.show_origin_modal;
        egui::Window::new(s.menu_set_origin)
            .order(egui::Order::Foreground)
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .fixed_size(Vec2::new(430.0, 240.0))
            .show(ctx, |ui| {
                ui.label(
                    RichText::new(
                        "100% offline mode (zero outbound lookup). Choose a preset or enter local coordinates:",
                    )
                    .color(p.text_secondary)
                    .size(12.0),
                );
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    for (label, country, code, city, lat, lon) in [
                        ("Taipei", "Taiwan", "TW", "Taipei", 25.0330, 121.5654),
                        ("Taichung", "Taiwan", "TW", "Taichung", 24.1477, 120.6736),
                        ("Kaohsiung", "Taiwan", "TW", "Kaohsiung", 22.6273, 120.3014),
                        ("Tokyo", "Japan", "JP", "Tokyo", 35.6762, 139.6503),
                        ("Hong Kong", "Hong Kong", "HK", "Hong Kong", 22.3193, 114.1694),
                        ("Singapore", "Singapore", "SG", "Singapore", 1.3521, 103.8198),
                        ("San Francisco", "United States", "US", "San Francisco", 37.7749, -122.4194),
                    ] {
                        if ui.small_button(label).clicked() {
                            self.origin_country_input = country.into();
                            self.origin_city_input = city.into();
                            self.origin_lat_input = format!("{lat:.4}");
                            self.origin_lon_input = format!("{lon:.4}");
                            self.control
                                .engine
                                .geoip
                                .set_origin(country, code, city, lat, lon);
                            self.cached_geo = self.control.engine.geo_snapshot();
                            self.world_map.reset_view_on_origin(Some(lon), Some(lat));
                            self.set_toast(format!("Origin: {country} · {city}"));
                        }
                    }
                });
                ui.add_space(8.0);
                egui::Grid::new("origin_form")
                    .num_columns(2)
                    .spacing([10.0, 6.0])
                    .show(ui, |ui| {
                        ui.label(RichText::new("Country / City:").color(p.text_secondary));
                        ui.horizontal(|ui| {
                            ui.add_sized(
                                [120.0, 24.0],
                                egui::TextEdit::singleline(&mut self.origin_country_input)
                                    .hint_text("Country"),
                            );
                            ui.add_sized(
                                [130.0, 24.0],
                                egui::TextEdit::singleline(&mut self.origin_city_input)
                                    .hint_text("City"),
                            );
                        });
                        ui.end_row();
                        ui.label(RichText::new("Lat / Lon:").color(p.text_secondary));
                        ui.horizontal(|ui| {
                            ui.add_sized(
                                [120.0, 24.0],
                                egui::TextEdit::singleline(&mut self.origin_lat_input)
                                    .hint_text("Lat (-85..85)"),
                            );
                            ui.add_sized(
                                [130.0, 24.0],
                                egui::TextEdit::singleline(&mut self.origin_lon_input)
                                    .hint_text("Lon (-180..180)"),
                            );
                        });
                        ui.end_row();
                    });
                ui.add_space(10.0);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button(s.btn_save_apply).clicked() {
                        if let (Ok(lat), Ok(lon)) = (
                            self.origin_lat_input.trim().parse::<f64>(),
                            self.origin_lon_input.trim().parse::<f64>(),
                        ) {
                            let ctry = self.origin_country_input.trim().to_string();
                            let city = self.origin_city_input.trim().to_string();
                            self.control
                                .engine
                                .geoip
                                .set_origin(&ctry, "", &city, lat, lon);
                            self.cached_geo = self.control.engine.geo_snapshot();
                            self.world_map.reset_view_on_origin(Some(lon), Some(lat));
                            self.set_toast(format!("Origin saved: {ctry} · {city}"));
                            self.show_origin_modal = false;
                        } else {
                            self.set_toast("Invalid lat/lon coordinates");
                        }
                    }
                    if ui.button(s.btn_cancel).clicked() {
                        self.show_origin_modal = false;
                    }
                });
            });
        if !open {
            self.show_origin_modal = false;
        }
    }

    fn open_offline_downloads_modal(&mut self) {
        if !self.geo_downloader.is_running() {
            self.geo_downloader.reset();
            self.geo_download_synced = false;
        }
        self.control.engine.security.reset_update_state();
        self.show_geoip_modal = true;
    }

    fn draw_geoip_modal(&mut self, ctx: &egui::Context, p: ThemePalette, s: &Strings) {
        let dl = self.geo_downloader.snapshot();
        let intel_upd = self.control.engine.security.update_snapshot();
        let intel_status = self.control.engine.security.intel_status();

        // Automatically refresh cached_geo as soon as GeoIP download (or background auto-update) completes
        if dl.phase == DownloadPhase::Done && !self.geo_download_synced {
            self.cached_geo = self.control.engine.geo_snapshot();
            self.geo_download_synced = true;
            let ver = self
                .cached_geo
                .db_status
                .city_build_date
                .as_deref()
                .unwrap_or("latest");
            self.set_toast(format!("Offline GeoIP loaded ({ver})"));
            if dl.silent_background && !self.show_geoip_modal {
                self.geo_downloader.reset();
            }
        }

        if !self.show_geoip_modal {
            return;
        }

        let geo_running = dl.phase == DownloadPhase::Running;
        let intel_running = intel_upd.phase == IntelUpdatePhase::Running;
        let any_running = geo_running || intel_running;
        let geo_installed = self.cached_geo.db_status.city_loaded;
        let intel_installed = intel_status.ip_count > 0 || intel_status.cidr_count > 0;

        let mut open = self.show_geoip_modal;
        let mut win = egui::Window::new(s.offline_modal_title)
            .order(egui::Order::Foreground)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .fixed_size(Vec2::new(630.0, 500.0));
        if !any_running {
            win = win.open(&mut open);
        }

        win.show(ctx, |ui| {
            // Top bar: summary + one-click Update All (strict Y-axis alignment)
            aligned_row(ui, 28.0, |ui| {
                ui.label(
                    RichText::new(
                        "100% local offline databases (zero outbound traffic unless triggered or opt-in).",
                    )
                    .color(p.text_secondary)
                    .size(11.5),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let all_btn = egui::Button::new(
                        RichText::new(s.offline_update_all)
                            .strong()
                            .color(p.text_on_accent)
                            .size(12.0),
                    )
                    .fill(p.accent)
                    .corner_radius(CornerRadius::same(7));
                    if ui.add_enabled(!any_running, all_btn).clicked() {
                        self.geo_download_synced = false;
                        self.geo_downloader
                            .start(Arc::clone(&self.control.engine.geoip), false, false);
                        self.control.engine.security.start_update_feeds();
                    }
                });
            });

            ui.add_space(6.0);

            // =========================================================================
            // Card 1: Offline GeoIP Database (DB-IP City + ASN Lite)
            // =========================================================================
            card_frame_for(p).show(ui, |ui| {
                aligned_row(ui, 26.0, |ui| {
                    ui.label(
                        RichText::new(s.offline_geoip_title)
                            .strong()
                            .color(p.text_primary)
                            .size(13.0),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if geo_installed {
                            let ver = self
                                .cached_geo
                                .db_status
                                .city_build_date
                                .as_deref()
                                .unwrap_or("MMDB");
                            let asn = if self.cached_geo.db_status.asn_loaded {
                                " + ASN"
                            } else {
                                ""
                            };
                            let col = if self.cached_geo.db_status.update_recommended {
                                p.warning
                            } else {
                                p.success
                            };
                            pill_badge_for(
                                ui,
                                &format!("{} ({ver}{asn})", s.dl_info_installed),
                                col,
                                p.mode,
                            );
                        } else {
                            pill_badge_for(ui, s.dl_info_not_installed, p.warning, p.mode);
                        }
                    });
                });

                ui.add_space(3.0);
                ui.label(
                    RichText::new(
                        "Source: https://download.db-ip.com/free/dbip-{city|asn}-lite-{YYYY-MM}.mmdb.gz (CC BY 4.0)",
                    )
                    .monospace()
                    .color(p.text_muted)
                    .size(10.5),
                );
                ui.label(
                    RichText::new(format!("Dir:    {}", geoip_dir().display()))
                        .monospace()
                        .color(p.text_muted)
                        .size(10.5),
                );

                ui.add_space(4.0);
                aligned_row(ui, 26.0, |ui| {
                    if ui
                        .checkbox(&mut self.geoip_settings.auto_update_geoip, s.menu_geoip_auto)
                        .changed()
                    {
                        save_geoip_settings(&self.geoip_settings);
                    }
                });

                ui.add_space(4.0);
                match dl.phase {
                    DownloadPhase::Running => {
                        let (frac, text) = match dl.total_bytes {
                            Some(tot) if tot > 0 => {
                                let f = (dl.downloaded_bytes as f32 / tot as f32).clamp(0.0, 1.0);
                                (
                                    f,
                                    format!(
                                        "{}  {:.1}% ({} / {})",
                                        dl.stage_label,
                                        f * 100.0,
                                        format_bytes(dl.downloaded_bytes),
                                        format_bytes(tot)
                                    ),
                                )
                            }
                            _ => (
                                0.0,
                                if dl.downloaded_bytes > 0 {
                                    format!(
                                        "{} ({})",
                                        dl.stage_label,
                                        format_bytes(dl.downloaded_bytes)
                                    )
                                } else {
                                    dl.stage_label.clone()
                                },
                            ),
                        };
                        aligned_row(ui, 26.0, |ui| {
                            let bar_w = (ui.available_width() - 84.0).max(180.0);
                            let mut bar = egui::ProgressBar::new(frac)
                                .desired_width(bar_w)
                                .text(text);
                            if dl.total_bytes.is_none() {
                                bar = bar.animate(true);
                            }
                            ui.add(bar);
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if ui.button(s.btn_cancel).clicked() {
                                    self.geo_downloader.cancel();
                                }
                            });
                        });
                        ctx.request_repaint_after(Duration::from_millis(80));
                    }
                    _ => {
                        aligned_row(ui, 26.0, |ui| {
                            match dl.phase {
                                DownloadPhase::UpToDate => {
                                    pill_badge_for(ui, "Up to date", p.success, p.mode);
                                }
                                DownloadPhase::Done => {
                                    pill_badge_for(ui, "Done", p.success, p.mode);
                                }
                                DownloadPhase::Failed | DownloadPhase::Cancelled => {
                                    pill_badge_for(ui, &dl.message, p.warning, p.mode);
                                }
                                _ => {}
                            }
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if ui.button(s.offline_geoip_btn).clicked() {
                                    self.geo_download_synced = false;
                                    self.geo_downloader.start(
                                        Arc::clone(&self.control.engine.geoip),
                                        false,
                                        false,
                                    );
                                }
                                if dl.phase == DownloadPhase::UpToDate
                                    && ui.button("Force Re-download").clicked()
                                {
                                    self.geo_download_synced = false;
                                    self.geo_downloader.start(
                                        Arc::clone(&self.control.engine.geoip),
                                        true,
                                        false,
                                    );
                                }
                                if ui.button(s.dl_info_open_folder).clicked() {
                                    let dir = geoip_dir();
                                    let _ = std::fs::create_dir_all(&dir);
                                    let _ = Command::new("explorer.exe").arg(&dir).spawn();
                                }
                            });
                        });
                    }
                }
            });

            ui.add_space(8.0);

            // =========================================================================
            // Card 2: Offline Threat IP Intel (Feodo C2 / Spamhaus DROP / Emerging)
            // =========================================================================
            card_frame_for(p).show(ui, |ui| {
                aligned_row(ui, 26.0, |ui| {
                    ui.label(
                        RichText::new(s.offline_intel_title)
                            .strong()
                            .color(p.text_primary)
                            .size(13.0),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if intel_installed {
                            let dt = intel_status
                                .last_updated
                                .as_deref()
                                .map(|d| format!(" · {d}"))
                                .unwrap_or_default();
                            let stale = self
                                .control
                                .engine
                                .security
                                .needs_update(self.geoip_settings.intel_update_interval_days);
                            pill_badge_for(
                                ui,
                                &format!(
                                    "{} IP / {} CIDR{dt}",
                                    intel_status.ip_count, intel_status.cidr_count
                                ),
                                if stale { p.warning } else { p.success },
                                p.mode,
                            );
                        } else {
                            pill_badge_for(ui, s.dl_info_not_installed, p.warning, p.mode);
                        }
                    });
                });

                ui.add_space(3.0);
                ui.label(
                    RichText::new(
                        "Sources: feodotracker.abuse.ch · www.spamhaus.org/drop · rules.emergingthreats.net",
                    )
                    .monospace()
                    .color(p.text_muted)
                    .size(10.5),
                );
                ui.label(
                    RichText::new(format!("Dir:     {}", threat_intel_dir().display()))
                        .monospace()
                        .color(p.text_muted)
                        .size(10.5),
                );

                ui.add_space(4.0);
                aligned_row(ui, 26.0, |ui| {
                    if ui
                        .checkbox(&mut self.geoip_settings.auto_update_intel, s.offline_intel_auto)
                        .changed()
                    {
                        save_geoip_settings(&self.geoip_settings);
                    }
                    ui.separator();
                    ui.label(
                        RichText::new(format!("{}:", s.offline_interval_label))
                            .color(p.text_secondary)
                            .size(11.5),
                    );
                    let cur_days = self.geoip_settings.intel_update_interval_days.max(1);
                    let mut picked_days = cur_days;
                    egui::ComboBox::from_id_salt("intel_auto_interval_days")
                        .width(72.0)
                        .selected_text(format!("{cur_days} {}", s.offline_days_unit))
                        .show_ui(ui, |ui| {
                            for d in [1u32, 3, 7] {
                                ui.selectable_value(
                                    &mut picked_days,
                                    d,
                                    format!("{d} {}", s.offline_days_unit),
                                );
                            }
                        });
                    if picked_days != cur_days {
                        self.geoip_settings.intel_update_interval_days = picked_days;
                        save_geoip_settings(&self.geoip_settings);
                    }
                });

                ui.add_space(4.0);
                if intel_running {
                    let frac = if intel_upd.step_total > 0 {
                        (intel_upd.step_index as f32 / intel_upd.step_total as f32).clamp(0.0, 1.0)
                    } else {
                        0.0
                    };
                    aligned_row(ui, 26.0, |ui| {
                        ui.add(
                            egui::ProgressBar::new(frac)
                                .desired_width(ui.available_width())
                                .text(&intel_upd.message)
                                .animate(true),
                        );
                    });
                    ctx.request_repaint_after(Duration::from_millis(100));
                } else {
                    aligned_row(ui, 26.0, |ui| {
                        match intel_upd.phase {
                            IntelUpdatePhase::Done => {
                                pill_badge_for(ui, "Done", p.success, p.mode);
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(&intel_upd.message)
                                            .color(p.text_secondary)
                                            .size(11.0),
                                    )
                                    .truncate(),
                                );
                            }
                            IntelUpdatePhase::Failed => {
                                pill_badge_for(ui, "Failed", p.warning, p.mode);
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(&intel_upd.message)
                                            .color(p.warning)
                                            .size(11.0),
                                    )
                                    .truncate(),
                                );
                            }
                            _ => {}
                        }
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.button(s.offline_intel_btn).clicked() {
                                self.control.engine.security.start_update_feeds();
                            }
                            if ui.button(s.dl_info_open_folder).clicked() {
                                let dir = threat_intel_dir();
                                let _ = std::fs::create_dir_all(&dir);
                                let _ = Command::new("explorer.exe").arg(&dir).spawn();
                            }
                        });
                    });
                }
            });

            ui.add_space(10.0);
            aligned_row(ui, 28.0, |ui| {
                if ui.button(s.dl_info_title).clicked() {
                    self.show_downloads_modal = true;
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.add_enabled(!any_running, egui::Button::new(s.btn_close)).clicked() {
                        self.show_geoip_modal = false;
                        self.geo_downloader.reset();
                        self.control.engine.security.reset_update_state();
                    }
                });
            });
        });

        if !open && !any_running {
            self.show_geoip_modal = false;
            self.geo_downloader.reset();
            self.control.engine.security.reset_update_state();
        }
    }

    fn apply_notify_command(&mut self, s: &Strings) {
        let Some(cmd) = self.control.engine.risk_notify.take_command() else {
            return;
        };
        let Some(alert) = self.control.engine.risk_notify.pending() else {
            self.set_toast(s.notify_need_alert);
            return;
        };
        match cmd {
            crate::risk_notify::NotifyUiCommand::Track => {
                match self.security_view.start_track_app(
                    &alert.app_path,
                    &alert.process_name,
                    self.last_sample_seq,
                ) {
                    Ok(()) => {
                        if let Some(snap) = &self.cached_frame.latest {
                            self.security_view.ingest_live(
                                self.last_sample_seq,
                                &snap.connections,
                                &self.cached_geo,
                                &self.control.engine,
                            );
                        }
                        self.security_view.toast(
                            format!("{}: {}", s.sec_watch_track_started, alert.process_name),
                            false,
                        );
                        self.active_tab = MainTab::Security;
                        self.control.engine.risk_notify.clear_pending();
                    }
                    Err(e) => self.set_toast(e),
                }
            }
            crate::risk_notify::NotifyUiCommand::Block => {
                let dir = if alert.direction.eq_ignore_ascii_case("IN") {
                    "in"
                } else {
                    "out"
                };
                match self.control.engine.remember_rule(
                    &alert.process_name,
                    &alert.app_path,
                    &alert.remote_ip,
                    dir,
                    "deny",
                    None,
                    "tray-risk-notify",
                ) {
                    Ok(_) => {
                        self.set_toast(format!(
                            "{} {} → {}",
                            s.notify_block, alert.process_name, alert.remote_ip
                        ));
                        self.active_tab = MainTab::Security;
                        self.control.engine.risk_notify.clear_pending();
                    }
                    Err(e) => {
                        self.set_toast(e);
                        self.active_tab = MainTab::Elevation;
                    }
                }
            }
        }
    }

    fn draw_risk_notify_banner(&mut self, ui: &mut egui::Ui, p: ThemePalette, s: &Strings) {
        let Some(alert) = self.control.engine.risk_notify.pending() else {
            return;
        };
        let title = match alert.kind {
            crate::risk_notify::RiskAlertKind::Critical => s.notify_title_critical,
            crate::risk_notify::RiskAlertKind::FirstOutbound => s.notify_title_first,
        };
        let is_admin = self.control.engine.enforce.is_admin();
        card_frame_for(p).show(ui, |ui| {
            aligned_row(ui, 28.0, |ui| {
                ui.label(
                    RichText::new(format!(
                        "{} · {}  {} → {}",
                        s.notify_banner, title, alert.process_name, alert.remote_ip
                    ))
                    .strong()
                    .color(if alert.kind == crate::risk_notify::RiskAlertKind::Critical {
                        p.danger
                    } else {
                        p.warning
                    })
                    .size(12.5),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button(s.notify_dismiss).clicked() {
                        self.control.engine.risk_notify.clear_pending();
                    }
                    let block = ui.add_enabled(is_admin, egui::Button::new(s.notify_block));
                    if !is_admin {
                        block.clone().on_hover_text(s.pol_need_admin_edit);
                    }
                    if block.clicked() {
                        self.control
                            .engine
                            .risk_notify
                            .queue_command(crate::risk_notify::NotifyUiCommand::Block);
                    }
                    if ui.button(s.notify_track).clicked() {
                        self.control
                            .engine
                            .risk_notify
                            .queue_command(crate::risk_notify::NotifyUiCommand::Track);
                    }
                });
            });
        });
    }

    fn sync_engine_state(&mut self) {
        // Hourly opt-in reminder (opens modal only — never starts a silent download)
        if self.last_periodic_check.elapsed() >= Duration::from_secs(3600) {
            self.last_periodic_check = Instant::now();
            let geo_due = self.geoip_settings.auto_update_geoip
                && self.cached_geo.db_status.city_loaded
                && self.cached_geo.db_status.update_recommended
                && !self.geo_downloader.is_running();
            let intel_due = self.geoip_settings.auto_update_intel
                && self
                    .control
                    .engine
                    .security
                    .needs_update(self.geoip_settings.intel_update_interval_days);
            if (geo_due || intel_due) && !self.show_geoip_modal {
                self.show_geoip_modal = true;
            }
        }

        if self.control.is_paused() {
            return;
        }
        let seq = self.control.engine.sample_seq();
        if seq != self.last_sample_seq {
            self.last_sample_seq = seq;
            self.cached_frame = self.control.engine.ui_frame();
            self.cached_geo = self.control.engine.geo_snapshot();

            // Feed active Watch Mode session continuously regardless of active tab
            if let Some(snap) = &self.cached_frame.latest {
                self.security_view.ingest_live(
                    seq,
                    &snap.connections,
                    &self.cached_geo,
                    &self.control.engine,
                );
            }

            if let Some(ref mut tray) = self.tray {
                if let Some(snap) = &self.cached_frame.latest {
                    let unit = self.control.rate_unit();
                    let s = tr(self.geoip_settings.language);
                    let tip = format!(
                        "NetTrafiq | ↓ {}  ↑ {} | {} {}",
                        format_rate(snap.aggregate.rx_rate, unit),
                        format_rate(snap.aggregate.tx_rate, unit),
                        snap.connections.len(),
                        s.geo_conns_unit
                    );
                    tray.update_tooltip(tip);
                }
            }
        }
    }

    fn draw_top_bar(&mut self, ctx: &egui::Context, ui: &mut egui::Ui, p: ThemePalette, s: &Strings) {
        let unit = self.control.rate_unit();
        let paused = self.control.is_paused();
        let floating_on = self.control.is_floating_visible();
        let cur_theme = self.geoip_settings.theme;
        let cur_lang = self.geoip_settings.language;

        // Slim single-row native toolbar (30px height, zero landing-page bloat)
        aligned_row(ui, 28.0, |ui| {
            // Left: restrained app wordmark + muted version + quiet live indicator dot
            ui.label(
                RichText::new(APP_NAME)
                    .strong()
                    .color(p.text_primary)
                    .size(14.5),
            );
            ui.label(
                RichText::new(format!("v{APP_VERSION}"))
                    .monospace()
                    .color(p.text_muted)
                    .size(11.0),
            );
            telemetry_vsep(ui, p);
            let (dot_col, status_txt, status_col) = if paused {
                (p.warning, s.status_paused, p.warning)
            } else {
                (p.success, s.status_live, p.text_muted)
            };
            draw_status_dot(ui, dot_col);
            ui.label(RichText::new(status_txt).color(status_col).size(11.5));

            // Right: compact native command controls
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 5.0;
                ui.spacing_mut().interact_size.y = 24.0;

                if self.tray.is_some()
                    && ui
                        .add(
                            egui::Button::new(
                                RichText::new(s.btn_to_tray).color(p.text_secondary).size(11.5),
                            )
                            .frame(false)
                            .min_size(Vec2::new(0.0, 24.0)),
                        )
                        .clicked()
                {
                    self.control.hide_main_window();
                }

                // Pause / Resume
                if draw_icon_pill_button(
                    ui,
                    if paused { IconKind::Play } else { IconKind::Pause },
                    if paused { s.btn_resume } else { s.btn_pause },
                    paused,
                    if paused { p.warning } else { p.text_secondary },
                    p,
                )
                .clicked()
                {
                    self.control.toggle_paused();
                }

                // Floating Bar toggle
                if draw_icon_pill_button(
                    ui,
                    IconKind::Pin,
                    if floating_on {
                        s.btn_floating_on
                    } else {
                        s.btn_floating_off
                    },
                    floating_on,
                    if floating_on { p.accent } else { p.text_secondary },
                    p,
                )
                .clicked()
                {
                    self.control.toggle_floating_visible();
                }

                // Unit toggle (ghost)
                if ui
                    .add(
                        egui::Button::new(
                            RichText::new(unit.label())
                                .monospace()
                                .color(p.text_muted)
                                .size(11.0),
                        )
                        .frame(false)
                        .min_size(Vec2::new(0.0, 24.0)),
                    )
                    .clicked()
                {
                    self.control.toggle_unit();
                }

                // Language selector
                let mut picked_lang = cur_lang;
                egui::ComboBox::from_id_salt("topbar_lang_picker")
                    .width(68.0)
                    .selected_text(
                        RichText::new(cur_lang.short_code())
                            .color(p.text_secondary)
                            .size(11.5),
                    )
                    .show_ui(ui, |ui| {
                        for lang in Language::ALL {
                            ui.selectable_value(&mut picked_lang, lang, lang.display_name());
                        }
                    });
                if picked_lang != cur_lang {
                    self.set_language(picked_lang);
                }

                // Theme toggle
                let (theme_icon, theme_lbl) = if cur_theme.is_dark() {
                    (IconKind::Sun, s.btn_theme_light)
                } else {
                    (IconKind::Moon, s.btn_theme_dark)
                };
                if draw_icon_pill_button(ui, theme_icon, theme_lbl, false, p.text_secondary, p)
                    .clicked()
                {
                    self.set_theme(ctx, cur_theme.toggle());
                }
            });
        });
    }

    fn draw_sidebar(&mut self, ui: &mut egui::Ui, p: ThemePalette, s: &Strings) {
        let conn_count = self
            .cached_frame
            .latest
            .as_ref()
            .map(|snap| snap.connections.len())
            .unwrap_or(0);
        let nic_count = self
            .cached_frame
            .latest
            .as_ref()
            .map(|snap| snap.interfaces.len())
            .unwrap_or(0);
        let alert_count = self.cached_frame.alerts.len();
        let deny_rule_count = self
            .control
            .engine
            .policy
            .list_rules()
            .into_iter()
            .filter(|r| r.enabled && !r.is_expired() && r.action.eq_ignore_ascii_case("deny"))
            .count();

        let (c2_hits, high_hits) = match &self.cached_frame.latest {
            Some(snap) => {
                let mut c2 = 0usize;
                let mut hi = 0usize;
                for c in &snap.connections {
                    let r = self.control.engine.security.assess_connection(c);
                    match r.level {
                        RiskLevel::Critical => c2 += 1,
                        RiskLevel::High => hi += 1,
                        _ => {}
                    }
                }
                (c2, hi)
            }
            None => (0, 0),
        };

        let sec_badge: Option<(String, Color32)> = if c2_hits > 0 {
            Some((format!("C2:{c2_hits}"), p.danger))
        } else if self.security_view.watch.is_active() {
            Some((
                format!("REC:{}", self.security_view.watch.endpoint_count()),
                p.accent,
            ))
        } else if high_hits > 0 {
            Some((format!("{high_hits}"), p.warning))
        } else {
            None
        };

        let conn_badge = if conn_count > 0 {
            Some((conn_count.to_string(), p.text_muted))
        } else {
            None
        };
        let nic_badge = if nic_count > 0 {
            Some((nic_count.to_string(), p.text_muted))
        } else {
            None
        };
        // Prefer "新N" for new-app alerts so the bare count is never mistaken for rule count.
        // Otherwise show active Deny rules (what "防火牆政策" usually means).
        let pol_badge = if alert_count > 0 {
            Some((format!("{}{alert_count}", s.nav_policy_new_prefix), p.warning))
        } else if deny_rule_count > 0 {
            Some((deny_rule_count.to_string(), p.danger))
        } else {
            None
        };

        ui.add_space(6.0);
        ui.label(
            RichText::new(s.nav_section_monitor)
                .color(p.text_muted)
                .size(10.5)
                .strong(),
        );
        ui.add_space(4.0);

        for (tab, icon, label, badge, urgent) in [
            (MainTab::Overview, IconKind::Globe, s.nav_overview, None, false),
            (MainTab::Connections, IconKind::Links, s.nav_connections, conn_badge, false),
            (MainTab::Interfaces, IconKind::NetworkCard, s.nav_interfaces, nic_badge, false),
            (MainTab::History, IconKind::BarChart, s.nav_history, None, false),
        ] {
            if draw_sidebar_nav_item(
                ui,
                icon,
                label,
                badge.as_ref().map(|(t, c)| (t.as_str(), *c)),
                self.active_tab == tab,
                urgent,
                p,
            ) {
                self.active_tab = tab;
            }
            ui.add_space(3.0);
        }

        ui.add_space(10.0);
        ui.separator();
        ui.add_space(8.0);
        ui.label(
            RichText::new(s.nav_section_defense)
                .color(p.text_muted)
                .size(10.5)
                .strong(),
        );
        ui.add_space(4.0);

        let elev_urgent = !self.control.engine.enforce.is_admin();
        for (tab, icon, label, badge, urgent) in [
            (
                MainTab::Elevation,
                IconKind::Key,
                s.nav_elevation,
                None,
                elev_urgent,
            ),
            (
                MainTab::Security,
                IconKind::Shield,
                s.nav_security,
                sec_badge,
                c2_hits > 0,
            ),
            (MainTab::Policy, IconKind::Firewall, s.nav_policy, pol_badge, false),
        ] {
            if draw_sidebar_nav_item(
                ui,
                icon,
                label,
                badge.as_ref().map(|(t, c)| (t.as_str(), *c)),
                self.active_tab == tab,
                urgent,
                p,
            ) {
                self.active_tab = tab;
            }
            ui.add_space(3.0);
        }

        // Bottom sidebar diagnostics: Privilege & Unified Offline DB (GeoIP + Threat IP) status
        ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
            ui.add_space(6.0);
            let geo_loaded = self.cached_geo.db_status.city_loaded;
            let geo_update = self.cached_geo.db_status.update_recommended;
            let intel_st = self.control.engine.security.intel_status();
            let intel_loaded = intel_st.ip_count > 0 || intel_st.cidr_count > 0;
            let intel_stale = self
                .control
                .engine
                .security
                .needs_update(self.geoip_settings.intel_update_interval_days);

            let (db_dot, db_text_col, db_label) = if !geo_loaded || !intel_loaded {
                (p.warning, p.warning, s.map_install_geoip)
            } else if geo_update || intel_stale {
                (p.warning, p.text_secondary, s.map_update_avail)
            } else {
                (p.success, p.text_muted, s.sidebar_offline_ready)
            };

            if draw_sidebar_status_row(ui, db_dot, db_label, db_text_col, p).clicked() {
                self.open_offline_downloads_modal();
            }

            ui.add_space(2.0);
            let is_admin = self.control.engine.enforce.is_admin();
            let (adm_dot, adm_text_col, adm_txt) = if is_admin {
                (p.success, p.text_muted, s.sidebar_admin_active)
            } else {
                (p.warning, p.text_secondary, s.sidebar_standard_user)
            };
            if draw_sidebar_status_row(ui, adm_dot, adm_txt, adm_text_col, p).clicked() {
                self.active_tab = MainTab::Elevation;
            }
            ui.add_space(6.0);
            ui.separator();
        });
    }

    fn draw_kpi_ribbon(&self, ui: &mut egui::Ui, p: ThemePalette, s: &Strings) {
        let unit = self.control.rate_unit();
        let (rx_rate, tx_rate, rx_pps, tx_pps, in_cnt, out_cnt, estab_cnt, listen_cnt, total_conns) =
            match &self.cached_frame.latest {
                Some(snap) => (
                    snap.aggregate.rx_rate,
                    snap.aggregate.tx_rate,
                    snap.aggregate.rx_pps,
                    snap.aggregate.tx_pps,
                    snap.direction_stats.in_count,
                    snap.direction_stats.out_count,
                    snap.tcp_states.get("ESTABLISHED").copied().unwrap_or(0),
                    snap.direction_stats.listen_count,
                    snap.connections.len(),
                ),
                None => (0.0, 0.0, 0.0, 0.0, 0, 0, 0, 0, 0),
            };

        let mut countries = HashSet::new();
        for loc in &self.cached_geo.locations {
            if !loc.country_code.is_empty() {
                countries.insert(loc.country_code.as_str());
            }
        }
        let today_total = self
            .cached_frame
            .today_rx
            .saturating_add(self.cached_frame.today_tx);

        // Edge-to-edge full-bleed telemetry strip (zero floating card box, single bottom hairline)
        let strip_resp = egui::Frame::new()
            .fill(p.bg_panel)
            .inner_margin(egui::Margin::symmetric(14, 9))
            .show(ui, |ui| {
                ui.columns(4, |cols| {
                    draw_telemetry_cell(
                        &mut cols[0],
                        s.kpi_rx,
                        "↓",
                        &format_rate(rx_rate, unit),
                        &format!("{} {}", s.kpi_peak, format_rate(self.cached_frame.peak_rx, unit)),
                        &format!("{:.0} pkt/s", rx_pps),
                        p.rx,
                        p,
                    );
                    draw_telemetry_cell(
                        &mut cols[1],
                        s.kpi_tx,
                        "↑",
                        &format_rate(tx_rate, unit),
                        &format!("{} {}", s.kpi_peak, format_rate(self.cached_frame.peak_tx, unit)),
                        &format!("{:.0} pkt/s", tx_pps),
                        p.tx,
                        p,
                    );
                    draw_telemetry_cell(
                        &mut cols[2],
                        s.kpi_conns,
                        "",
                        &format!("↙ {in_cnt}  /  ↗ {out_cnt}"),
                        &format!("{} {total_conns}", s.kpi_total),
                        &format!("ESTABLISHED {estab_cnt} / LISTEN {listen_cnt}"),
                        p.text_primary,
                        p,
                    );
                    draw_telemetry_cell(
                        &mut cols[3],
                        s.kpi_today_geo,
                        "",
                        &format_bytes(today_total),
                        &format!(
                            "↓ {}  ↑ {}",
                            format_bytes(self.cached_frame.today_rx),
                            format_bytes(self.cached_frame.today_tx),
                        ),
                        &format!(
                            "{} {} / {} {}",
                            countries.len(),
                            s.kpi_countries,
                            self.cached_geo.locations.len(),
                            s.kpi_cities
                        ),
                        p.text_primary,
                        p,
                    );
                });
            });

        // Continuous bottom hairline + subtle 1px vertical dividers between the 4 columns
        let r = strip_resp.response.rect;
        let painter = ui.painter();
        painter.line_segment(
            [Pos2::new(r.left(), r.bottom()), Pos2::new(r.right(), r.bottom())],
            Stroke::new(1.0_f32, p.border_subtle),
        );
        for i in 1..4 {
            let x = r.left() + r.width() * (i as f32 / 4.0);
            painter.line_segment(
                [Pos2::new(x, r.top() + 10.0), Pos2::new(x, r.bottom() - 10.0)],
                Stroke::new(1.0_f32, p.border_subtle),
            );
        }
    }

    fn draw_overview_tab(&mut self, ui: &mut egui::Ui, p: ThemePalette, s: &Strings) {
        let unit = self.control.rate_unit();

        // Refresh today's top-apps cache every 5s while on Overview
        let need_top_refresh = self
            .last_top_apps_refresh
            .map(|t| t.elapsed() >= Duration::from_secs(5))
            .unwrap_or(true);
        if need_top_refresh {
            self.cached_top_apps_today = self.control.engine.get_top_apps(true, 10);
            self.last_top_apps_refresh = Some(Instant::now());
        }

        // Reconcile live risk counts with sidebar badge so numbers never contradict
        let (live_c2, live_high) = match &self.cached_frame.latest {
            Some(snap) => {
                let mut c2 = 0u32;
                let mut hi = 0u32;
                for c in &snap.connections {
                    match self.control.engine.security.assess_connection(c).level {
                        RiskLevel::Critical => c2 += 1,
                        RiskLevel::High => hi += 1,
                        _ => {}
                    }
                }
                (c2, hi)
            }
            None => (0, 0),
        };
        let (_, _, first_out_hits) = self.security_view.today_summary_counts();
        let (status_dot, status_text, status_text_col) = if live_c2 > 0 || live_high > 0 {
            (p.danger, s.ov_today_status_alert, p.danger)
        } else if first_out_hits > 0 {
            (p.warning, s.ov_today_status_notice, p.warning)
        } else {
            (p.success, s.ov_today_status_ok, p.text_secondary)
        };
        let top_app_first = self.cached_top_apps_today.first().cloned();

        let status_strip_resp = egui::Frame::new()
            .fill(p.bg_canvas)
            .inner_margin(egui::Margin::symmetric(14, 5))
            .show(ui, |ui| {
                aligned_row(ui, 20.0, |ui| {
                    draw_status_dot(ui, status_dot);
                    ui.label(
                        RichText::new(status_text)
                            .color(status_text_col)
                            .size(11.5),
                    );
                    telemetry_vsep(ui, p);

                    // First outbound count (click -> Security)
                    let first_col = if first_out_hits > 0 {
                        p.warning
                    } else {
                        p.text_muted
                    };
                    if ui
                        .add(
                            egui::Label::new(
                                RichText::new(format!(
                                    "{} {first_out_hits}",
                                    s.ov_summary_first_out
                                ))
                                .color(first_col)
                                .size(11.5),
                            )
                            .sense(egui::Sense::click()),
                        )
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .clicked()
                    {
                        self.security_view.sub_tab =
                            crate::ui::security_view::SecuritySubTab::LiveRisk;
                        self.active_tab = MainTab::Security;
                    }

                    telemetry_vsep(ui, p);

                    // Live Threats & High-risk count (matches sidebar badge 1:1)
                    let threat_col = if live_c2 > 0 {
                        p.danger
                    } else if live_high > 0 {
                        p.warning
                    } else {
                        p.text_muted
                    };
                    if ui
                        .add(
                            egui::Label::new(
                                RichText::new(format!(
                                    "{} {live_c2}   {} {live_high}",
                                    s.ov_summary_threats, s.ov_summary_high
                                ))
                                .color(threat_col)
                                .size(11.5),
                            )
                            .sense(egui::Sense::click()),
                        )
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .clicked()
                    {
                        self.security_view.sub_tab =
                            crate::ui::security_view::SecuritySubTab::LiveRisk;
                        self.active_tab = MainTab::Security;
                    }

                    telemetry_vsep(ui, p);

                    // Top app today (click -> filter in Connections)
                    if let Some(ref top) = top_app_first {
                        if ui
                            .add(
                                egui::Label::new(
                                    RichText::new(format!(
                                        "{} {} ({})",
                                        s.ov_summary_top_app,
                                        top.process_name,
                                        format_bytes(top.total_bytes)
                                    ))
                                    .color(p.accent)
                                    .size(11.5),
                                )
                                .truncate()
                                .sense(egui::Sense::click()),
                            )
                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                            .clicked()
                        {
                            self.connections_view.search = top.process_name.clone();
                            self.active_tab = MainTab::Connections;
                        }
                    } else {
                        ui.label(
                            RichText::new(format!(
                                "{} {}",
                                s.ov_summary_top_app, s.ov_summary_no_app
                            ))
                            .color(p.text_muted)
                            .size(11.5),
                        );
                    }
                });
            });
        let sr = status_strip_resp.response.rect;
        ui.painter().line_segment(
            [Pos2::new(sr.left(), sr.bottom()), Pos2::new(sr.right(), sr.bottom())],
            Stroke::new(1.0_f32, p.border_subtle),
        );

        let avail = ui.available_size();
        let left_w = (avail.x * 0.62).max(400.0).min((avail.x - 280.0).max(320.0));
        let right_w = (avail.x - left_w - 1.0).max(260.0);
        let content_h = avail.y.max(320.0);

        // Edge-to-edge 2-column split pane separated by a single continuous 1px vertical hairline
        let split_resp = ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = 0.0;

            // Left pane: Interactive Vector World Map (zero floating card frame)
            ui.allocate_ui_with_layout(
                Vec2::new(left_w, content_h),
                egui::Layout::top_down(egui::Align::LEFT),
                |ui| {
                    egui::Frame::new()
                        .fill(p.bg_canvas)
                        .inner_margin(egui::Margin::symmetric(12, 8))
                        .show(ui, |ui| {
                            ui.set_min_size(Vec2::new(left_w - 24.0, content_h - 16.0));
                            let selected = self.connections_view.geo_filter_key.as_deref();
                            let (clicked_opt, open_geoip) =
                                self.world_map
                                    .show(ui, &self.cached_geo, unit, selected, p, s);
                            if open_geoip {
                                self.open_offline_downloads_modal();
                            }
                            if let Some(clicked_key) = clicked_opt {
                                if let Some(loc) = self
                                    .cached_geo
                                    .locations
                                    .iter()
                                    .find(|l| l.key == clicked_key)
                                {
                                    self.connections_view
                                        .set_geo_filter(loc.key.clone(), loc.label.clone());
                                    self.active_tab = MainTab::Connections;
                                }
                            }
                        });
                },
            );

            // Right pane: Live Waveform (top) + Regions / Top Apps list (bottom)
            ui.allocate_ui_with_layout(
                Vec2::new(right_w, content_h),
                egui::Layout::top_down(egui::Align::LEFT),
                |ui| {
                    let wave_resp = egui::Frame::new()
                        .fill(p.bg_canvas)
                        .inner_margin(egui::Margin::symmetric(12, 8))
                        .show(ui, |ui| {
                            aligned_row(ui, 22.0, |ui| {
                                ui.label(
                                    RichText::new(s.wave_title)
                                        .strong()
                                        .color(p.text_primary)
                                        .size(12.5),
                                );
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        let (rx_now, tx_now) = self
                                            .cached_frame
                                            .latest
                                            .as_ref()
                                            .map(|snap| {
                                                (snap.aggregate.rx_rate, snap.aggregate.tx_rate)
                                            })
                                            .unwrap_or((0.0, 0.0));
                                        ui.label(
                                            RichText::new(format!(
                                                "↑ {}",
                                                format_rate_compact(tx_now, unit)
                                            ))
                                            .monospace()
                                            .color(p.tx)
                                            .size(11.0),
                                        );
                                        ui.add_space(6.0);
                                        ui.label(
                                            RichText::new(format!(
                                                "↓ {}",
                                                format_rate_compact(rx_now, unit)
                                            ))
                                            .monospace()
                                            .color(p.rx)
                                            .size(11.0),
                                        );
                                    },
                                );
                            });
                            ui.add_space(4.0);
                            draw_waveform(
                                ui,
                                &self.cached_frame.rx_series,
                                &self.cached_frame.tx_series,
                                unit,
                                138.0,
                                p,
                                s,
                            );
                        });
                    let wr = wave_resp.response.rect;
                    ui.painter().line_segment(
                        [Pos2::new(wr.left(), wr.bottom()), Pos2::new(wr.right(), wr.bottom())],
                        Stroke::new(1.0_f32, p.border_subtle),
                    );

                    let rem_h = ui.available_height().max(140.0);
                    egui::Frame::new()
                        .fill(p.bg_canvas)
                        .inner_margin(egui::Margin::symmetric(12, 8))
                        .show(ui, |ui| {
                            ui.set_min_height((rem_h - 16.0).max(110.0));
                        aligned_row(ui, 24.0, |ui| {
                            if ui
                                .selectable_label(
                                    self.overview_right_panel == OverviewRightPanel::Regions,
                                    RichText::new(format!(
                                        "{} ({})",
                                        s.ov_tab_regions,
                                        self.cached_geo.locations.len()
                                    ))
                                    .strong()
                                    .size(12.0),
                                )
                                .clicked()
                            {
                                self.overview_right_panel = OverviewRightPanel::Regions;
                            }
                            if ui
                                .selectable_label(
                                    self.overview_right_panel == OverviewRightPanel::TopApps,
                                    RichText::new(format!(
                                        "{} ({})",
                                        s.ov_tab_top_apps,
                                        self.cached_top_apps_today.len()
                                    ))
                                    .strong()
                                    .size(12.0),
                                )
                                .clicked()
                            {
                                self.overview_right_panel = OverviewRightPanel::TopApps;
                            }
                        });
                        ui.add_space(4.0);

                        if self.overview_right_panel == OverviewRightPanel::TopApps {
                            if self.cached_top_apps_today.is_empty() {
                                ui.vertical_centered(|ui| {
                                    ui.add_space(20.0);
                                    ui.label(
                                        RichText::new(s.ov_top_apps_empty)
                                            .color(p.text_muted)
                                            .size(11.5),
                                    );
                                    if !self.control.engine.enforce.is_admin() {
                                        ui.add_space(8.0);
                                        if ui.button(s.nav_elevation).clicked() {
                                            self.active_tab = MainTab::Elevation;
                                        }
                                    }
                                });
                            } else {
                                let max_bytes = self
                                    .cached_top_apps_today
                                    .iter()
                                    .map(|a| a.total_bytes)
                                    .max()
                                    .unwrap_or(1)
                                    .max(1);
                                let mut filter_app: Option<String> = None;
                                let mut track_app: Option<(String, String)> = None;

                                egui::ScrollArea::vertical()
                                    .id_salt("overview_top_apps_scroll")
                                    .max_height((rem_h - 62.0).max(80.0))
                                    .show(ui, |ui| {
                                        for (idx, app) in
                                            self.cached_top_apps_today.iter().enumerate()
                                        {
                                            egui::Frame::new()
                                                .inner_margin(egui::Margin::symmetric(4, 5))
                                                .show(ui, |ui| {
                                                    ui.horizontal(|ui| {
                                                        ui.label(
                                                            RichText::new(format!("#{}", idx + 1))
                                                                .monospace()
                                                                .color(p.text_muted)
                                                                .size(11.0),
                                                        );
                                                        ui.add(
                                                            egui::Label::new(
                                                                RichText::new(&app.process_name)
                                                                    .strong()
                                                                    .color(p.text_primary)
                                                                    .size(12.0),
                                                            )
                                                            .truncate(),
                                                        )
                                                        .on_hover_text(&app.app_path);
                                                        ui.with_layout(
                                                            egui::Layout::right_to_left(
                                                                egui::Align::Center,
                                                            ),
                                                            |ui| {
                                                                if ui
                                                                    .small_button(
                                                                        s.ov_top_apps_track_btn,
                                                                    )
                                                                    .clicked()
                                                                {
                                                                    track_app = Some((
                                                                        app.app_path.clone(),
                                                                        app.process_name.clone(),
                                                                    ));
                                                                }
                                                                if ui
                                                                    .small_button(
                                                                        s.ov_top_apps_filter_btn,
                                                                    )
                                                                    .clicked()
                                                                {
                                                                    filter_app = Some(
                                                                        app.process_name.clone(),
                                                                    );
                                                                }
                                                            },
                                                        );
                                                    });
                                                    ui.horizontal(|ui| {
                                                        ui.label(
                                                            RichText::new(format!(
                                                                "{}  (↓{} ↑{})",
                                                                format_bytes(app.total_bytes),
                                                                format_bytes(app.rx_bytes),
                                                                format_bytes(app.tx_bytes)
                                                            ))
                                                            .monospace()
                                                            .color(p.text_secondary)
                                                            .size(10.5),
                                                        );
                                                    });
                                                    let bar_w =
                                                        (ui.available_width() - 2.0).max(40.0);
                                                    let (rect, _) = ui.allocate_exact_size(
                                                        Vec2::new(bar_w, 5.0),
                                                        egui::Sense::hover(),
                                                    );
                                                    let painter = ui.painter_at(rect);
                                                    painter.rect_filled(
                                                        rect,
                                                        CornerRadius::same(2),
                                                        p.bg_surface,
                                                    );
                                                    let rx_w = (app.rx_bytes as f64
                                                        / max_bytes as f64)
                                                        as f32
                                                        * rect.width();
                                                    let tx_w = (app.tx_bytes as f64
                                                        / max_bytes as f64)
                                                        as f32
                                                        * rect.width();
                                                    if rx_w > 0.5 {
                                                        painter.rect_filled(
                                                            Rect::from_min_size(
                                                                rect.min,
                                                                Vec2::new(rx_w, rect.height()),
                                                            ),
                                                            CornerRadius::same(2),
                                                            p.rx,
                                                        );
                                                    }
                                                    if tx_w > 0.5 {
                                                        painter.rect_filled(
                                                            Rect::from_min_size(
                                                                Pos2::new(
                                                                    rect.left() + rx_w,
                                                                    rect.top(),
                                                                ),
                                                                Vec2::new(tx_w, rect.height()),
                                                            ),
                                                            CornerRadius::same(2),
                                                            p.tx,
                                                        );
                                                    }
                                                });
                                            ui.separator();
                                        }
                                    });

                                if let Some(name) = filter_app {
                                    self.connections_view.search = name;
                                    self.active_tab = MainTab::Connections;
                                }
                                if let Some((app_path, process_name)) = track_app {
                                    let empty = Vec::new();
                                    let conns = self
                                        .cached_frame
                                        .latest
                                        .as_ref()
                                        .map(|snap| &snap.connections)
                                        .unwrap_or(&empty);
                                    match self.security_view.start_track_app(
                                        &app_path,
                                        &process_name,
                                        self.last_sample_seq,
                                    ) {
                                        Ok(()) => {
                                            self.security_view.ingest_live(
                                                self.last_sample_seq,
                                                conns,
                                                &self.cached_geo,
                                                &self.control.engine,
                                            );
                                            self.security_view.toast(
                                                format!(
                                                    "{}: {process_name}",
                                                    s.sec_watch_track_started
                                                ),
                                                false,
                                            );
                                            self.active_tab = MainTab::Security;
                                        }
                                        Err(e) => self.set_toast(e),
                                    }
                                }
                            }
                        } else if self.cached_geo.locations.is_empty() {
                            ui.vertical_centered(|ui| {
                                ui.add_space(24.0);
                                if self.cached_geo.db_status.city_loaded {
                                    ui.label(
                                        RichText::new(s.geo_no_conns)
                                            .color(p.text_muted)
                                            .size(12.0),
                                    );
                                } else {
                                    ui.label(
                                        RichText::new(s.geo_no_db)
                                            .color(p.text_muted)
                                            .size(12.0),
                                    );
                                    ui.add_space(8.0);
                                    if ui.button(s.offline_modal_title).clicked() {
                                        self.open_offline_downloads_modal();
                                    }
                                }
                            });
                        } else {
                            let mut focus_target: Option<(f64, f64)> = None;
                            let mut filter_target: Option<(String, String)> = None;

                            egui::ScrollArea::vertical()
                                .max_height((rem_h - 52.0).max(80.0))
                                .show(ui, |ui| {
                                    for loc in &self.cached_geo.locations {
                                        let title = if loc.city.is_empty() {
                                            loc.label.clone()
                                        } else {
                                            format!("{}, {}", loc.country, loc.city)
                                        };
                                        let sub = if !loc.isp.is_empty() {
                                            loc.isp.clone()
                                        } else {
                                            format!("{} IP", loc.ip_count)
                                        };
                                        let desired = Vec2::new(ui.available_width(), 40.0);
                                        let (row_rect, row_resp) =
                                            ui.allocate_exact_size(desired, egui::Sense::click());
                                        let painter = ui.painter();
                                        if row_resp.hovered() {
                                            painter.rect_filled(
                                                row_rect,
                                                CornerRadius::same(4),
                                                p.bg_hover,
                                            );
                                            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                                        }
                                        // Title (left top)
                                        let count_str =
                                            format!("{} {}", loc.conn_count, s.geo_conns_unit);
                                        let count_galley = painter.layout_no_wrap(
                                            count_str,
                                            egui::FontId::monospace(11.0),
                                            p.text_secondary,
                                        );
                                        let count_x = row_rect.right() - count_galley.size().x - 6.0;
                                        painter.galley(
                                            Pos2::new(count_x, row_rect.top() + 6.0),
                                            count_galley,
                                            p.text_secondary,
                                        );
                                        let max_title_w =
                                            (count_x - row_rect.left() - 12.0).max(40.0);
                                        let title_galley = painter.layout(
                                            title,
                                            egui::FontId::proportional(12.0),
                                            p.text_primary,
                                            max_title_w,
                                        );
                                        painter.galley(
                                            Pos2::new(row_rect.left() + 6.0, row_rect.top() + 5.0),
                                            title_galley,
                                            p.text_primary,
                                        );
                                        // Subtitle: ISP or IP count (left bottom, muted)
                                        let sub_galley = painter.layout(
                                            sub,
                                            egui::FontId::proportional(10.5),
                                            p.text_muted,
                                            (row_rect.width() - 12.0).max(40.0),
                                        );
                                        painter.galley(
                                            Pos2::new(row_rect.left() + 6.0, row_rect.top() + 22.0),
                                            sub_galley,
                                            p.text_muted,
                                        );
                                        // Subtle bottom hairline
                                        painter.line_segment(
                                            [
                                                Pos2::new(row_rect.left() + 4.0, row_rect.bottom()),
                                                Pos2::new(row_rect.right() - 4.0, row_rect.bottom()),
                                            ],
                                            Stroke::new(1.0_f32, p.border_subtle),
                                        );
                                        let tip = format!(
                                            "IN {} / OUT {} ({} IP)",
                                            loc.in_count, loc.out_count, loc.ip_count
                                        );
                                        let row_resp = row_resp.on_hover_text(tip);
                                        if row_resp.clicked() {
                                            filter_target =
                                                Some((loc.key.clone(), loc.label.clone()));
                                        } else if row_resp.secondary_clicked() {
                                            if let (Some(lon), Some(lat)) = (loc.lon, loc.lat) {
                                                focus_target = Some((lon, lat));
                                            }
                                        }
                                    }
                                });

                            if let Some((lon, lat)) = focus_target {
                                self.world_map.focus_lon_lat(lon, lat, 3.0);
                            }
                            if let Some((key, label)) = filter_target {
                                self.connections_view.set_geo_filter(key, label);
                                self.active_tab = MainTab::Connections;
                            }
                        }
                    });
                },
            );
        });
        // Single continuous 1px vertical hairline dividing left map and right column
        let sp = split_resp.response.rect;
        let div_x = sp.left() + left_w;
        ui.painter().line_segment(
            [Pos2::new(div_x, sp.top()), Pos2::new(div_x, sp.bottom())],
            Stroke::new(1.0_f32, p.border_subtle),
        );
    }

    fn draw_status_bar(
        &mut self,
        ctx: &egui::Context,
        ui: &mut egui::Ui,
        p: ThemePalette,
        s: &Strings,
    ) {
        if let Some((_, ts)) = &self.status_toast {
            if ts.elapsed().as_secs_f32() > 4.0 {
                self.status_toast = None;
            }
        }

        aligned_row(ui, 20.0, |ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            if let Some((ref msg, _)) = self.status_toast {
                pill_badge_for(ui, msg, p.success, p.mode);
                telemetry_vsep(ui, p);
            }
            if let Some(snap) = &self.cached_frame.latest {
                let pub_ip = self.public_ip.snapshot();
                let checking = pub_ip.phase == PublicIpPhase::Checking;
                ui.label(
                    RichText::new(&snap.hostname)
                        .color(p.text_secondary)
                        .size(11.0),
                );
                telemetry_vsep(ui, p);
                ui.label(
                    RichText::new(format!("LAN {}", snap.primary_ip()))
                        .monospace()
                        .color(p.text_muted)
                        .size(11.0),
                );
                telemetry_vsep(ui, p);
                let ip_col = match pub_ip.phase {
                    PublicIpPhase::Ready => p.rx,
                    PublicIpPhase::Failed => p.warning,
                    _ => p.text_muted,
                };
                let ip_resp = ui.label(
                    RichText::new(format!("IP {}", pub_ip.ip))
                        .monospace()
                        .color(ip_col)
                        .size(11.0),
                );
                if !pub_ip.message.is_empty() {
                    ip_resp.on_hover_text(&pub_ip.message);
                } else {
                    ip_resp.on_hover_text(s.top_internet_ip_hint);
                }
                let probe_hover = if checking {
                    s.top_internet_ip_updating
                } else {
                    s.top_internet_ip_hint
                };
                if draw_spinning_refresh_button(ui, checking, p.text_muted, probe_hover).clicked() {
                    self.public_ip.start();
                }
                if checking {
                    ctx.request_repaint_after(Duration::from_millis(120));
                }
                telemetry_vsep(ui, p);
                ui.add(
                    egui::Label::new(
                        RichText::new(&snap.os_info)
                            .color(p.text_muted)
                            .size(11.0),
                    )
                    .truncate(),
                )
                .on_hover_text(&snap.os_info);
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(
                    RichText::new(format!(
                        "{} {}",
                        s.statusbar_uptime,
                        format_uptime(self.cached_frame.uptime_sec)
                    ))
                    .monospace()
                    .color(p.text_muted)
                    .size(11.0),
                );
                if let Some(url) = self.control.engine.http_url() {
                    telemetry_vsep(ui, p);
                    ui.label(
                        RichText::new(format!("API {url}"))
                            .monospace()
                            .color(p.text_muted)
                            .size(11.0),
                    );
                }
            });
        });
    }
}

impl eframe::App for NetTrafiqApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // Ensure main window Win32 HWND is cached on first frame
        let hwnd = self.control.refresh_main_hwnd();
        if self.start_minimized_pending && hwnd != 0 {
            self.start_minimized_pending = false;
            self.control.hide_main_window();
            return;
        }

        // Sync visibility if restored externally (e.g. second launch single-instance wake)
        if !self.control.is_main_visible() && self.control.is_win32_main_visible() {
            self.control.main_visible.store(true, Ordering::SeqCst);
            self.control.engine.risk_notify.set_main_visible(true);
        }

        // Follow Windows system theme when enabled
        if self.geoip_settings.follow_system_theme {
            let sys = ThemeMode::from_system();
            if sys != self.applied_theme {
                self.geoip_settings.theme = sys;
                self.applied_theme = sys;
                apply_theme(ctx, sys);
                self.control.set_theme(sys);
            }
        } else {
            let cur_theme = self.geoip_settings.theme;
            if cur_theme != self.applied_theme {
                apply_theme(ctx, cur_theme);
                self.applied_theme = cur_theme;
            }
        }
        let cur_theme = self.geoip_settings.theme;
        let p = palette(cur_theme);
        let s = tr(self.geoip_settings.language);

        self.sync_engine_state();

        // Adapt collector cadence: 1s always; when fully idle in tray, keep 1s but stop UI redraw.
        let main_vis = self.control.is_main_visible();
        let float_vis = self.control.is_floating_visible();
        self.control.engine.set_sample_interval_ms(1000);

        // Intercept main window close button -> minimize to system tray instead of quitting
        if ctx.input(|i| i.viewport().close_requested())
            && !self.control.is_quitting()
            && self.tray.is_some()
        {
            ctx.send_viewport_cmd(ViewportCommand::CancelClose);
            self.control.hide_main_window();
        }

        // Keep floating bar viewport registered so it survives tray-hide of the main window.
        register_floating_bar_viewport(ctx, Arc::clone(&self.control));

        if main_vis {
            self.apply_notify_command(s);
            self.handle_shortcuts(ctx);
            let unit = self.control.rate_unit();

            egui::TopBottomPanel::top("nettrafiq_menubar")
                .frame(
                    egui::Frame::new()
                        .fill(p.bg_menubar)
                        .stroke(Stroke::new(1.0_f32, p.border_subtle))
                        .inner_margin(egui::Margin::symmetric(8, 3)),
                )
                .show(ctx, |ui| {
                    self.draw_menu_bar(ctx, ui, s);
                });

            egui::TopBottomPanel::top("nettrafiq_topbar")
                .frame(
                    egui::Frame::new()
                        .fill(p.bg_panel)
                        .stroke(Stroke::new(1.0_f32, p.border_subtle))
                        .inner_margin(egui::Margin::symmetric(12, 4)),
                )
                .show(ctx, |ui| {
                    self.draw_top_bar(ctx, ui, p, s);
                });

            egui::TopBottomPanel::bottom("nettrafiq_statusbar")
                .frame(
                    egui::Frame::new()
                        .fill(p.bg_menubar)
                        .stroke(Stroke::new(1.0_f32, p.border_subtle))
                        .inner_margin(egui::Margin::symmetric(12, 3)),
                )
                .show(ctx, |ui| {
                    self.draw_status_bar(ctx, ui, p, s);
                });

            // App Shell Left Navigation Sidebar
            egui::SidePanel::left("nettrafiq_sidebar")
                .resizable(false)
                .exact_width(196.0)
                .frame(
                    egui::Frame::new()
                        .fill(p.bg_sidebar)
                        .stroke(Stroke::new(1.0_f32, p.border_subtle))
                        .inner_margin(egui::Margin::symmetric(10, 10)),
                )
                .show(ctx, |ui| {
                    self.draw_sidebar(ui, p, s);
                });

            egui::CentralPanel::default()
                .frame(
                    egui::Frame::new()
                        .fill(p.bg_canvas)
                        .inner_margin(egui::Margin::same(0)),
                )
                .show(ctx, |ui| {
                    ui.spacing_mut().item_spacing.y = 0.0;
                    self.draw_kpi_ribbon(ui, p, s);
                    self.draw_risk_notify_banner(ui, p, s);

                    if self.active_tab == MainTab::Overview {
                        self.draw_overview_tab(ui, p, s);
                    } else {
                        egui::Frame::new()
                            .inner_margin(egui::Margin::symmetric(12, 10))
                            .show(ui, |ui| {
                                ui.spacing_mut().item_spacing.y = 6.0;
                                match self.active_tab {
                                    MainTab::Overview => {}
                                    MainTab::Connections => {
                            let empty = Vec::new();
                            let conns = self
                                .cached_frame
                                .latest
                                .as_ref()
                                .map(|snap| &snap.connections)
                                .unwrap_or(&empty);
                            if let Some(ConnectionsUiAction::TrackApp {
                                app_path,
                                process_name,
                            }) = self.connections_view.show(
                                ui,
                                conns,
                                &self.cached_geo,
                                &self.control.engine,
                                unit,
                                p,
                                s,
                            ) {
                                match self.security_view.start_track_app(
                                    &app_path,
                                    &process_name,
                                    self.last_sample_seq,
                                ) {
                                    Ok(()) => {
                                        self.security_view.ingest_live(
                                            self.last_sample_seq,
                                            conns,
                                            &self.cached_geo,
                                            &self.control.engine,
                                        );
                                        self.security_view.toast(
                                            format!(
                                                "{}: {process_name}",
                                                s.sec_watch_track_started
                                            ),
                                            false,
                                        );
                                        self.active_tab = MainTab::Security;
                                    }
                                    Err(e) => self.connections_view.toast(e),
                                }
                            }
                        }
                        MainTab::Security => {
                            let empty = Vec::new();
                            let conns = self
                                .cached_frame
                                .latest
                                .as_ref()
                                .map(|snap| &snap.connections)
                                .unwrap_or(&empty);
                            match self.security_view.show(
                                ui,
                                self.last_sample_seq,
                                conns,
                                &self.cached_geo,
                                &self.control.engine,
                                p,
                                s,
                            ) {
                                Some(SecurityUiAction::OpenOfflineDownloads) => {
                                    self.open_offline_downloads_modal();
                                }
                                None => {}
                            }
                        }
                        MainTab::Interfaces => {
                            let empty = std::collections::HashMap::new();
                            let ifaces = self
                                .cached_frame
                                .latest
                                .as_ref()
                                .map(|snap| &snap.interfaces)
                                .unwrap_or(&empty);
                            self.interfaces_view.show(ui, ifaces, unit, p, s);
                        }
                        MainTab::History => {
                            self.history_view.show(ui, &self.control.engine, p, s);
                        }
                        MainTab::Policy => {
                            self.policy_view.show(
                                ui,
                                &self.control.engine,
                                &self.cached_frame.alerts,
                                p,
                                s,
                            );
                        }
                        MainTab::Elevation => {
                            if self.elevation_view.show(ui, &self.control.engine, p, s) {
                                self.control.quit_for_elevated_relaunch();
                            }
                        }
                                }
                            });
                    }
                });

            self.poll_update_check_ui();
            self.draw_modal_scrim(ctx, p);
            self.draw_about_modal(ctx, p, s);
            self.draw_downloads_modal(ctx, p, s);
            self.draw_origin_modal(ctx, p, s);
            self.draw_geoip_modal(ctx, p, s);
            self.draw_update_modal(ctx, p, s);

            let delay = if self.active_tab == MainTab::Overview && !self.control.is_paused() {
                Duration::from_millis(33)
            } else {
                Duration::from_millis(250)
            };
            ctx.request_repaint_after(delay);
        } else if float_vis {
            // Floating bar alone: ~5–8 fps is enough for speed readout.
            ctx.request_repaint_after(Duration::from_millis(180));
        }
        // Fully idle in tray (no main, no floating): no GPU repaint requests.
        let _ = float_vis;
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.control.engine.stop();
    }
}

/// Draw a sidebar navigation item with a 3px active accent bar, vector icon, label, and optional count badge.
fn apply_security_settings(engine: &DesktopEngine, settings: &GeoIpSettings) {
    engine
        .security
        .set_detection_config(settings.detection.clone());
    engine.security.set_allowlist(TrustAllowlist::from_lists(
        &settings.trusted_apps,
        &settings.trusted_ips,
    ));
}

fn draw_sidebar_nav_item(
    ui: &mut egui::Ui,
    icon: IconKind,
    label: &str,
    badge: Option<(&str, Color32)>,
    active: bool,
    urgent: bool,
    p: ThemePalette,
) -> bool {
    let desired = Vec2::new(ui.available_width(), 34.0);
    let (rect, resp) = ui.allocate_exact_size(desired, egui::Sense::click());
    let hovered = resp.hovered();

    let bg = if active {
        p.bg_active
    } else if hovered {
        p.bg_hover
    } else {
        Color32::TRANSPARENT
    };

    let painter = ui.painter();
    if bg != Color32::TRANSPARENT {
        painter.rect_filled(rect, CornerRadius::same(4), bg);
    }
    if active {
        let bar = Rect::from_min_max(
            Pos2::new(rect.left() + 1.0, rect.top() + 7.0),
            Pos2::new(rect.left() + 3.5, rect.bottom() - 7.0),
        );
        let accent_col = if urgent { p.danger } else { p.accent };
        painter.rect_filled(bar, CornerRadius::same(2), accent_col);
    }

    let fg = if urgent {
        p.danger
    } else if active {
        p.accent
    } else if hovered {
        p.text_primary
    } else {
        p.text_secondary
    };

    let icon_rect = Rect::from_center_size(
        Pos2::new(rect.left() + 20.0, rect.center().y),
        Vec2::splat(15.0),
    );
    paint_icon(painter, icon_rect, icon, fg);

    let font_id = egui::FontId::proportional(12.5);
    painter.text(
        Pos2::new(rect.left() + 34.0, rect.center().y),
        egui::Align2::LEFT_CENTER,
        label,
        font_id,
        if active { p.text_primary } else { fg },
    );

    if let Some((b_text, b_col)) = badge {
        let b_font = egui::FontId::monospace(10.5);
        let is_alert_badge = b_col != p.text_muted;
        let galley = painter.layout_no_wrap(b_text.to_string(), b_font, b_col);
        if is_alert_badge {
            let b_w = galley.size().x + 10.0;
            let b_rect = Rect::from_center_size(
                Pos2::new(rect.right() - b_w * 0.5 - 6.0, rect.center().y),
                Vec2::new(b_w, 17.0),
            );
            let fill_alpha = if p.mode.is_dark() { 26 } else { 20 };
            painter.rect_filled(
                b_rect,
                CornerRadius::same(3),
                Color32::from_rgba_unmultiplied(b_col.r(), b_col.g(), b_col.b(), fill_alpha),
            );
            painter.galley(
                Pos2::new(
                    b_rect.center().x - galley.size().x * 0.5,
                    b_rect.center().y - galley.size().y * 0.5,
                ),
                galley,
                b_col,
            );
        } else {
            painter.galley(
                Pos2::new(
                    rect.right() - galley.size().x - 8.0,
                    rect.center().y - galley.size().y * 0.5,
                ),
                galley,
                b_col,
            );
        }
    }

    resp.clicked()
}

/// Centered hairline divider for the top telemetry strip (matches text Y center).
fn telemetry_vsep(ui: &mut egui::Ui, p: ThemePalette) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(7.0, 14.0), egui::Sense::hover());
    let x = rect.center().x;
    let y = rect.center().y;
    ui.painter().line_segment(
        [Pos2::new(x, y - 5.0), Pos2::new(x, y + 5.0)],
        Stroke::new(1.0_f32, p.border_subtle),
    );
}

/// Compact spinning refresh control for opt-in Public IP probe (8pt glyph).
/// Layout slot matches the telemetry row height so the glyph centers on the text Y axis.
fn draw_spinning_refresh_button(
    ui: &mut egui::Ui,
    spinning: bool,
    accent: Color32,
    hover: &str,
) -> egui::Response {
    // Slot ≈ label line height; glyph itself stays 8pt inside the slot.
    let slot = Vec2::new(14.0, 14.0);
    let glyph = 8.0_f32;
    let sense = if spinning {
        egui::Sense::hover()
    } else {
        egui::Sense::click()
    };
    let (rect, resp) = ui.allocate_exact_size(slot, sense);
    let hovered = resp.hovered();
    let col = if spinning {
        accent
    } else if hovered {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        accent
    } else {
        Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), 180)
    };

    let center = rect.center();
    let r = (glyph * 0.42).max(2.0);
    let painter = ui.painter();
    let angle = if spinning {
        (ui.input(|i| i.time) as f32) * 6.0
    } else {
        0.0
    };
    let (sa, ca) = angle.sin_cos();
    // Arc-ish refresh glyph: circle segment + arrow head, rotated while probing.
    let mut pts = Vec::with_capacity(10);
    for i in 0..=8 {
        let t = -0.9 + (i as f32 / 8.0) * 4.6;
        let x = t.cos() * r;
        let y = t.sin() * r;
        pts.push(Pos2::new(
            center.x + ca * x - sa * y,
            center.y + sa * x + ca * y,
        ));
    }
    painter.add(egui::Shape::line(pts, Stroke::new(1.0_f32, col)));
    let arrow_tip = Pos2::new(
        center.x + ca * (r * 0.15) - sa * (-r * 0.55),
        center.y + sa * (r * 0.15) + ca * (-r * 0.55),
    );
    let a = Pos2::new(
        center.x + ca * (r * 0.55) - sa * (-r * 0.15),
        center.y + sa * (r * 0.55) + ca * (-r * 0.15),
    );
    let b = Pos2::new(
        center.x + ca * (-r * 0.05) - sa * (-r * 0.85),
        center.y + sa * (-r * 0.05) + ca * (-r * 0.85),
    );
    painter.add(egui::Shape::line(
        vec![a, arrow_tip, b],
        Stroke::new(1.0_f32, col),
    ));

    resp.on_hover_text(hover)
}

/// Compact pill button with a crisp vector icon + text label for the top bar and sidebar footer.
fn draw_icon_pill_button(
    ui: &mut egui::Ui,
    icon: IconKind,
    label: &str,
    active: bool,
    accent: Color32,
    p: ThemePalette,
) -> egui::Response {
    let font_id = egui::FontId::proportional(12.0);
    let text_col = if active { accent } else { p.text_primary };
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_string(), font_id, text_col);
    let desired = Vec2::new(galley.size().x + 34.0, 26.0);
    let (rect, resp) = ui.allocate_exact_size(desired, egui::Sense::click());
    let hovered = resp.hovered();

    let fill = if active {
        Color32::from_rgba_unmultiplied(
            accent.r(),
            accent.g(),
            accent.b(),
            if p.mode.is_dark() { 26 } else { 20 },
        )
    } else if hovered {
        p.bg_hover
    } else {
        Color32::TRANSPARENT
    };

    let painter = ui.painter();
    if fill != Color32::TRANSPARENT {
        painter.rect_filled(rect, CornerRadius::same(4), fill);
    }

    let icon_rect = Rect::from_center_size(
        Pos2::new(rect.left() + 14.0, rect.center().y),
        Vec2::splat(13.5),
    );
    paint_icon(painter, icon_rect, icon, accent);

    painter.galley(
        Pos2::new(
            rect.left() + 26.0,
            rect.center().y - galley.size().y * 0.5,
        ),
        galley,
        text_col,
    );

    resp
}

/// Quiet 6px status indicator dot for native toolbar / status strip.
fn draw_status_dot(ui: &mut egui::Ui, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(8.0, 14.0), egui::Sense::hover());
    ui.painter().circle_filled(rect.center(), 3.0, color);
}

/// Restrained native flat status row for the sidebar footer (replaces loud pill buttons).
fn draw_sidebar_status_row(
    ui: &mut egui::Ui,
    dot_color: Color32,
    label: &str,
    text_color: Color32,
    p: ThemePalette,
) -> egui::Response {
    let desired = Vec2::new(ui.available_width(), 24.0);
    let (rect, resp) = ui.allocate_exact_size(desired, egui::Sense::click());
    let hovered = resp.hovered();
    let painter = ui.painter();
    if hovered {
        painter.rect_filled(rect, CornerRadius::same(4), p.bg_hover);
    }
    painter.circle_filled(Pos2::new(rect.left() + 10.0, rect.center().y), 3.0, dot_color);
    let fg = if hovered { p.text_primary } else { text_color };
    painter.text(
        Pos2::new(rect.left() + 20.0, rect.center().y),
        egui::Align2::LEFT_CENTER,
        label,
        egui::FontId::proportional(11.5),
        fg,
    );
    resp
}

/// Clean single-column cell inside the edge-to-edge native Telemetry Strip.
#[allow(clippy::too_many_arguments)]
fn draw_telemetry_cell(
    ui: &mut egui::Ui,
    title: &str,
    prefix: &str,
    value: &str,
    subtitle: &str,
    tooltip: &str,
    prefix_color: Color32,
    p: ThemePalette,
) {
    let resp = ui.vertical(|ui| {
        ui.spacing_mut().item_spacing.y = 2.0;
        ui.label(RichText::new(title).color(p.text_muted).size(11.0));
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            if !prefix.is_empty() {
                ui.label(
                    RichText::new(prefix)
                        .monospace()
                        .color(prefix_color)
                        .strong()
                        .size(16.0),
                );
            }
            ui.label(
                RichText::new(value)
                    .monospace()
                    .color(p.text_primary)
                    .strong()
                    .size(16.5),
            );
        });
        ui.add(
            egui::Label::new(RichText::new(subtitle).color(p.text_muted).size(10.5)).truncate(),
        );
    });
    if !tooltip.is_empty() {
        resp.response.on_hover_text(tooltip);
    }
}

/// Render a single transparent download entry with live local file status and Copy URL button.
fn draw_download_source_row(
    ui: &mut egui::Ui,
    title: &str,
    filename: &str,
    url: &str,
    desc: &str,
    local_path: &std::path::Path,
    p: ThemePalette,
    s: &Strings,
) -> bool {
    let mut copy_clicked = false;
    let meta = std::fs::metadata(local_path).ok();

    egui::Frame::new()
        .fill(p.bg_card)
        .stroke(Stroke::new(1.0_f32, p.border_subtle))
        .corner_radius(CornerRadius::same(7))
        .inner_margin(egui::Margin::symmetric(10, 7))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new(title).strong().color(p.text_primary).size(12.0));
                ui.label(
                    RichText::new(filename)
                        .monospace()
                        .color(p.accent)
                        .size(11.0),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.small_button(s.dl_info_copy_url).clicked() {
                        copy_clicked = true;
                    }
                    if let Some(m) = &meta {
                        let modified_s = m
                            .modified()
                            .ok()
                            .map(|st| {
                                let dt: chrono::DateTime<Local> = st.into();
                                dt.format("%Y-%m-%d %H:%M").to_string()
                            })
                            .unwrap_or_default();
                        let badge_txt = if modified_s.is_empty() {
                            format!("{} · {}", s.dl_info_installed, format_bytes(m.len()))
                        } else {
                            format!(
                                "{} · {} · {}",
                                s.dl_info_installed,
                                format_bytes(m.len()),
                                modified_s
                            )
                        };
                        pill_badge_for(ui, &badge_txt, p.success, p.mode);
                    } else {
                        pill_badge_for(ui, s.dl_info_not_installed, p.text_muted, p.mode);
                    }
                });
            });
            ui.label(RichText::new(desc).color(p.text_secondary).size(11.0));
            ui.label(
                RichText::new(format!("URL: {url}"))
                    .monospace()
                    .color(p.text_muted)
                    .size(10.5),
            );
            // Sidecar written as `<file>.sha256` (e.g. dbip-city-lite.mmdb.sha256).
            let sidecar = PathBuf::from(format!("{}.sha256", local_path.display()));
            let hash_txt = std::fs::read_to_string(&sidecar)
                .ok()
                .map(|h| h.trim().to_string())
                .or_else(|| {
                    if local_path.is_file() {
                        crate::integrity::sha256_file(local_path).ok()
                    } else {
                        None
                    }
                });
            if let Some(h) = hash_txt {
                ui.label(
                    RichText::new(format!(
                        "{}: {}",
                        s.dl_info_sha256,
                        crate::integrity::short_hash(&h)
                    ))
                    .monospace()
                    .color(p.text_muted)
                    .size(10.5),
                )
                .on_hover_text(h);
            }
        });

    copy_clicked
}
