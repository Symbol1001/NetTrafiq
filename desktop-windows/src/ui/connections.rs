//! Virtualized high-frequency connections table (Light/Dark + i18n + Windows context actions).

use crate::api::{DesktopEngine, GeoSnapshot};
use crate::collector::ConnectionInfo;
use crate::enforce::{kill_tcp_connection, terminate_process};
use crate::geoip::normalize_ip;
use crate::security::{ConnectionRisk, RiskLevel};
use crate::ui::format::{format_bytes, format_endpoint, format_rate_compact, RateUnit};
use crate::ui::i18n::Strings;
use crate::ui::security_view::risk_badge_style;
use crate::ui::table_layout::{flex_table, ColSpec};
use crate::ui::theme::{
    aligned_row, centered_header_cell, centered_sortable_header_cell, pill_badge_for, ThemePalette,
};
use eframe::egui::{self, RichText};
use std::process::Command;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnSortColumn {
    Default,
    Risk,
    Direction,
    Proto,
    Status,
    Local,
    Remote,
    Location,
    Isp,
    Flow,
    Process,
}

pub struct ConnectionsViewState {
    pub status_filter: String,
    pub dir_filter: String,
    pub public_only: bool,
    pub risky_only: bool,
    pub freeze: bool,
    pub frozen_snapshot: Vec<ConnectionInfo>,
    pub geo_filter_key: Option<String>,
    pub geo_filter_label: String,
    pub search: String,
    pub sort_by: ConnSortColumn,
    pub sort_desc: bool,
    pub status_message: Option<(String, std::time::Instant)>,
}

impl Default for ConnectionsViewState {
    fn default() -> Self {
        Self {
            status_filter: "ALL".into(),
            dir_filter: "ALL".into(),
            public_only: false,
            risky_only: false,
            freeze: false,
            frozen_snapshot: Vec::new(),
            geo_filter_key: None,
            geo_filter_label: String::new(),
            search: String::new(),
            sort_by: ConnSortColumn::Default,
            sort_desc: false,
            status_message: None,
        }
    }
}

impl ConnectionsViewState {
    pub fn set_geo_filter(&mut self, key: String, label: String) {
        self.geo_filter_key = Some(key);
        self.geo_filter_label = label;
    }

    pub fn clear_geo_filter(&mut self) {
        self.geo_filter_key = None;
        self.geo_filter_label.clear();
    }

    pub fn toast(&mut self, msg: impl Into<String>) {
        self.status_message = Some((msg.into(), std::time::Instant::now()));
    }

    fn toggle_sort(&mut self, col: ConnSortColumn) {
        if self.sort_by == col {
            self.sort_desc = !self.sort_desc;
        } else {
            self.sort_by = col;
            self.sort_desc = matches!(col, ConnSortColumn::Flow | ConnSortColumn::Risk);
        }
    }

    pub fn show(
        &mut self,
        ui: &mut egui::Ui,
        live_conns: &[ConnectionInfo],
        geo: &GeoSnapshot,
        engine: &DesktopEngine,
        unit: RateUnit,
        p: ThemePalette,
        s: &Strings,
    ) -> Option<ConnectionsUiAction> {
        let is_admin = engine.enforce.is_admin();
        if let Some((_, ts)) = &self.status_message {
            if ts.elapsed().as_secs_f32() > 3.5 {
                self.status_message = None;
            }
        }

        let source_owned: Vec<ConnectionInfo> = if self.freeze {
            self.frozen_snapshot.clone()
        } else {
            live_conns.to_vec()
        };
        let source: &[ConnectionInfo] = &source_owned;

        let mut c_estab = 0usize;
        let mut c_listen = 0usize;
        let mut c_tw = 0usize;
        let mut c_cw = 0usize;
        let mut c_udp = 0usize;
        for c in source {
            match c.status.as_str() {
                "ESTABLISHED" => c_estab += 1,
                "LISTEN" => c_listen += 1,
                "TIME_WAIT" => c_tw += 1,
                "CLOSE_WAIT" => c_cw += 1,
                "UNCONN" => c_udp += 1,
                _ => {}
            }
        }

        // Row 1: Status & Direction filter chips (strict Y-axis alignment)
        aligned_row(ui, 26.0, |ui| {
            let status_items = [
                ("ALL", format!("{} ({})", s.filter_all, source.len())),
                ("ESTABLISHED", format!("ESTAB ({c_estab})")),
                ("LISTEN", format!("LISTEN ({c_listen})")),
                ("TIME_WAIT", format!("TIME_WAIT ({c_tw})")),
                ("CLOSE_WAIT", format!("CLOSE_WAIT ({c_cw})")),
                ("UNCONN", format!("UDP ({c_udp})")),
            ];
            for (code, label) in status_items {
                let selected = self.status_filter == code;
                if ui.selectable_label(selected, label).clicked() {
                    self.status_filter = code.to_string();
                }
            }
            ui.separator();
            for (dir, label) in [
                ("ALL", s.filter_all_dirs),
                ("IN", "IN"),
                ("OUT", "OUT"),
                ("LOCAL", "LOCAL"),
            ] {
                let selected = self.dir_filter == dir;
                if ui.selectable_label(selected, label).clicked() {
                    self.dir_filter = dir.to_string();
                }
            }
        });

        ui.add_space(3.0);

        // Row 2: Toggles, Geo Filter Chip, Search Box (strict Y-axis alignment)
        aligned_row(ui, 26.0, |ui| {
            if ui.selectable_label(self.public_only, s.filter_public_only).clicked() {
                self.public_only = !self.public_only;
            }
            if ui
                .selectable_label(
                    self.risky_only,
                    RichText::new(s.filter_risky_only).color(if self.risky_only {
                        p.warning
                    } else {
                        p.text_secondary
                    }),
                )
                .clicked()
            {
                self.risky_only = !self.risky_only;
            }
            let freeze_label = if self.freeze { s.filter_frozen } else { s.filter_freeze };
            if ui.selectable_label(self.freeze, freeze_label).clicked() {
                self.freeze = !self.freeze;
                if self.freeze {
                    self.frozen_snapshot = live_conns.to_vec();
                } else {
                    self.frozen_snapshot.clear();
                }
            }
            if self.geo_filter_key.is_some() {
                let label = format!("{}  ×", self.geo_filter_label);
                if ui
                    .add_sized([0.0, 24.0], egui::Button::new(RichText::new(label).color(p.warning).strong()))
                    .clicked()
                {
                    self.clear_geo_filter();
                }
            }
            ui.separator();
            ui.label(RichText::new(s.search_label).color(p.text_muted));
            ui.add_sized(
                [240.0, 24.0],
                egui::TextEdit::singleline(&mut self.search)
                    .hint_text(s.search_hint)
                    .vertical_align(egui::Align::Center),
            );
            if !self.search.is_empty() && ui.button(s.btn_clear).clicked() {
                self.search.clear();
            }

            let any_filter_active = self.status_filter != "ALL"
                || self.dir_filter != "ALL"
                || self.public_only
                || self.risky_only
                || self.geo_filter_key.is_some()
                || !self.search.is_empty();
            if any_filter_active
                && ui
                    .button(RichText::new(s.conn_reset_filters).color(p.warning))
                    .clicked()
            {
                self.status_filter = "ALL".into();
                self.dir_filter = "ALL".into();
                self.public_only = false;
                self.risky_only = false;
                self.clear_geo_filter();
                self.search.clear();
            }

            if let Some((ref msg, _)) = self.status_message {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    pill_badge_for(ui, msg, p.success, p.mode);
                });
            }
        });

        ui.add_space(4.0);

        let query = self.search.trim().to_ascii_lowercase();
        let mut rows: Vec<(&ConnectionInfo, ConnectionRisk, String, String, String, String, String)> = source
            .iter()
            .filter_map(|c| {
                if self.status_filter != "ALL" && c.status != self.status_filter {
                    return None;
                }
                if self.dir_filter != "ALL" && c.direction != self.dir_filter {
                    return None;
                }
                let rip = normalize_ip(&c.remote_addr);
                let geo_info = geo.ip_map.get(&rip);
                let domain = geo.domain_map.get(&rip).cloned().unwrap_or_default();
                let scope = geo_info.map(|g| g.scope.as_str()).unwrap_or("unspecified");
                if self.public_only && scope != "public" {
                    return None;
                }
                let risk = engine.security.assess_connection(c);
                if self.risky_only && risk.level == RiskLevel::Safe {
                    return None;
                }
                if let Some(ref gkey) = self.geo_filter_key {
                    let ckey = geo_info
                        .map(|g| format!("{}|{}|{}", g.country_code, g.region, g.city))
                        .unwrap_or_default();
                    if &ckey != gkey {
                        return None;
                    }
                }
                let loc_label = geo_info
                    .map(|g| g.label.clone())
                    .unwrap_or_else(|| "-".into());
                let isp = geo_info
                    .map(|g| {
                        if g.isp.is_empty() {
                            "-".into()
                        } else {
                            g.isp.clone()
                        }
                    })
                    .unwrap_or_else(|| "-".into());
                let local_ep = format_endpoint(&c.local_addr, c.local_port);
                let remote_ep = format_endpoint(&c.remote_addr, c.remote_port);

                if !query.is_empty() {
                    let hay = format!(
                        "{} {} {} {} {} {} {} {} {} {}",
                        c.process_name,
                        c.app_path,
                        c.pid.map(|pid| pid.to_string()).unwrap_or_default(),
                        local_ep,
                        remote_ep,
                        domain,
                        loc_label,
                        isp,
                        c.status,
                        risk.reasons.join(" ")
                    )
                    .to_ascii_lowercase();
                    if !hay.contains(&query) {
                        return None;
                    }
                }
                Some((c, risk, local_ep, remote_ep, domain, loc_label, isp))
            })
            .collect();

        let sort_by = self.sort_by;
        let sort_desc = self.sort_desc;
        rows.sort_by(|a, b| {
            let ord = match sort_by {
                ConnSortColumn::Default => b
                    .1
                    .level
                    .cmp(&a.1.level)
                    .then_with(|| status_rank(&a.0.status).cmp(&status_rank(&b.0.status)))
                    .then_with(|| {
                        let fa = a.0.rx_rate + a.0.tx_rate;
                        let fb = b.0.rx_rate + b.0.tx_rate;
                        fb.partial_cmp(&fa).unwrap_or(std::cmp::Ordering::Equal)
                    })
                    .then_with(|| a.0.process_name.cmp(&b.0.process_name)),
                ConnSortColumn::Risk => a.1.level.cmp(&b.1.level),
                ConnSortColumn::Direction => a.0.direction.cmp(&b.0.direction),
                ConnSortColumn::Proto => a.0.proto.cmp(&b.0.proto),
                ConnSortColumn::Status => a.0.status.cmp(&b.0.status),
                ConnSortColumn::Local => a.2.cmp(&b.2),
                ConnSortColumn::Remote => {
                    let ra = if a.4.is_empty() { a.3.as_str() } else { a.4.as_str() };
                    let rb = if b.4.is_empty() { b.3.as_str() } else { b.4.as_str() };
                    ra.cmp(rb).then_with(|| a.3.cmp(&b.3))
                }
                ConnSortColumn::Location => a.5.cmp(&b.5),
                ConnSortColumn::Isp => a.6.cmp(&b.6),
                ConnSortColumn::Flow => (a.0.rx_rate + a.0.tx_rate)
                    .partial_cmp(&(b.0.rx_rate + b.0.tx_rate))
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then_with(|| (a.0.rx_bytes + a.0.tx_bytes).cmp(&(b.0.rx_bytes + b.0.tx_bytes))),
                ConnSortColumn::Process => a
                    .0
                    .process_name
                    .to_ascii_lowercase()
                    .cmp(&b.0.process_name.to_ascii_lowercase())
                    .then_with(|| a.0.pid.cmp(&b.0.pid)),
            };
            if sort_desc { ord.reverse() } else { ord }
        });

        let row_count = rows.len();
        let mut pending_action: Option<RowAction> = None;

        let avail_w = ui.available_width();
        let avail_h = ui.available_height().max(180.0);
        egui::Frame::new()
            .fill(p.bg_panel)
            .stroke(egui::Stroke::new(1.0_f32, p.border_subtle))
            .corner_radius(egui::CornerRadius::same(2))
            .inner_margin(egui::Margin::same(4))
            .show(ui, |ui| {
                let inner_w = (avail_w - 14.0).max(200.0);
                let inner_h = (avail_h - 14.0).max(160.0);
                ui.set_min_width(inner_w);
                egui::ScrollArea::horizontal()
                    .id_salt("conns_table_hscroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.set_min_width(inner_w);
                        const CONN_COLS: &[ColSpec] = &[
                            ColSpec::fixed(74.0, 58.0),   // risk
                            ColSpec::fixed(62.0, 52.0),   // dir
                            ColSpec::fixed(56.0, 46.0),   // proto
                            ColSpec::fixed(98.0, 78.0),   // status
                            ColSpec::flex(1.3, 110.0),    // process
                            ColSpec::flex(1.3, 110.0),    // remote
                            ColSpec::flex(1.0, 100.0),    // location
                            ColSpec::flex(0.9, 90.0),     // isp
                            ColSpec::fixed(140.0, 100.0), // local
                            ColSpec::fixed(112.0, 88.0),  // flow
                            ColSpec::fixed(168.0, 140.0), // policy
                        ];
                        flex_table(ui, "conns_table", inner_w, CONN_COLS)
                            .striped(true)
                            .resizable(true)
                            .auto_shrink([false, false])
                            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                            .min_scrolled_height(inner_h)
                            .max_scroll_height(inner_h)
                            .header(26.0, |mut header| {
                        let cols = [
                            (s.col_risk, ConnSortColumn::Risk),
                            (s.col_dir, ConnSortColumn::Direction),
                            (s.col_proto, ConnSortColumn::Proto),
                            (s.col_status, ConnSortColumn::Status),
                            (s.col_process, ConnSortColumn::Process),
                            (s.col_remote, ConnSortColumn::Remote),
                            (s.col_location, ConnSortColumn::Location),
                            (s.col_isp, ConnSortColumn::Isp),
                            (s.col_local, ConnSortColumn::Local),
                            (s.col_flow, ConnSortColumn::Flow),
                        ];
                        for (title, col_id) in cols {
                            header.col(|ui| {
                                let arrow = if self.sort_by == col_id {
                                    if self.sort_desc { " ↓" } else { " ↑" }
                                } else {
                                    ""
                                };
                                let label = format!("{title}{arrow}");
                                if centered_sortable_header_cell(
                                    ui,
                                    &label,
                                    self.sort_by == col_id,
                                    p,
                                ) {
                                    self.toggle_sort(col_id);
                                }
                            });
                        }
                        header.col(|ui| {
                            centered_header_cell(ui, s.col_policy, p);
                        });
                    })
                .body(|body| {
                    body.rows(26.0, row_count, |mut row| {
                        let idx = row.index();
                        let (
                            c,
                            ref risk,
                            ref local_ep,
                            ref remote_ep,
                            ref domain,
                            ref loc_label,
                            ref isp,
                        ) = rows[idx];

                        let dir_color = match c.direction.as_str() {
                            "IN" => p.success,
                            "OUT" => p.accent,
                            "LISTEN" => p.violet,
                            _ => p.text_muted,
                        };
                        let dir_text = match c.direction.as_str() {
                            "IN" => "IN",
                            "OUT" => "OUT",
                            "LISTEN" => "LISTEN",
                            "LOCAL" => "LOCAL",
                            other => other,
                        };
                        let status_color = match c.status.as_str() {
                            "ESTABLISHED" => p.success,
                            "LISTEN" => p.violet,
                            "TIME_WAIT" | "CLOSE_WAIT" => p.warning,
                            "SYN_SENT" | "SYN_RECV" => p.accent,
                            _ => p.text_muted,
                        };
                        let proc_display = match c.pid {
                            Some(pid) => format!("{} ({pid})", c.process_name),
                            None => c.process_name.clone(),
                        };

                        let attach_ctx = |resp: egui::Response, action_slot: &mut Option<RowAction>| {
                            resp.context_menu(|ui| {
                                ui.label(
                                    RichText::new(format!("{}  ->  {}", c.process_name, remote_ep))
                                        .strong()
                                        .color(p.accent)
                                        .size(11.5),
                                );
                                ui.separator();
                                if !c.app_path.is_empty() && ui.button(s.ctx_reveal_exe).clicked() {
                                    *action_slot = Some(RowAction::RevealInExplorer(c.app_path.clone()));
                                    ui.close_menu();
                                }
                                if ui.button(s.ctx_copy_ip).clicked() {
                                    *action_slot = Some(RowAction::CopyText(
                                        normalize_ip(&c.remote_addr),
                                        s.ctx_copy_ip.into(),
                                    ));
                                    ui.close_menu();
                                }
                                if !c.app_path.is_empty() && ui.button(s.ctx_copy_path).clicked() {
                                    *action_slot = Some(RowAction::CopyText(
                                        c.app_path.clone(),
                                        s.ctx_copy_path.into(),
                                    ));
                                    ui.close_menu();
                                }
                                if ui.button(s.ctx_filter_proc).clicked() {
                                    *action_slot = Some(RowAction::FilterProcess(c.process_name.clone()));
                                    ui.close_menu();
                                }
                                if (!c.process_name.is_empty() && c.process_name != "-")
                                    && ui
                                        .button(RichText::new(s.sec_btn_track).color(p.accent))
                                        .on_hover_text(s.sec_btn_track_hint)
                                        .clicked()
                                {
                                    *action_slot = Some(RowAction::TrackApp {
                                        app_path: c.app_path.clone(),
                                        process_name: c.process_name.clone(),
                                    });
                                    ui.close_menu();
                                }
                                ui.separator();
                                let allow_perm = ui.add_enabled(is_admin, egui::Button::new(s.ctx_allow_perm));
                                if !is_admin {
                                    allow_perm.clone().on_hover_text(s.pol_need_admin_edit);
                                }
                                if allow_perm.clicked() {
                                    *action_slot = Some(RowAction::SavePolicy {
                                        process: c.process_name.clone(),
                                        app_path: c.app_path.clone(),
                                        remote_ip: normalize_ip(&c.remote_addr),
                                        direction: c.direction.clone(),
                                        action: "allow".into(),
                                        ttl: None,
                                    });
                                    ui.close_menu();
                                }
                                let allow_15 = ui.add_enabled(is_admin, egui::Button::new(s.ctx_allow_15m));
                                if !is_admin {
                                    allow_15.clone().on_hover_text(s.pol_need_admin_edit);
                                }
                                if allow_15.clicked() {
                                    *action_slot = Some(RowAction::SavePolicy {
                                        process: c.process_name.clone(),
                                        app_path: c.app_path.clone(),
                                        remote_ip: normalize_ip(&c.remote_addr),
                                        direction: c.direction.clone(),
                                        action: "allow".into(),
                                        ttl: Some(900),
                                    });
                                    ui.close_menu();
                                }
                                let deny_app =
                                    ui.add_enabled(is_admin, egui::Button::new(s.ctx_deny_perm));
                                if !is_admin {
                                    deny_app.clone().on_hover_text(s.pol_need_admin_edit);
                                }
                                if deny_app.clicked() {
                                    *action_slot = Some(RowAction::SavePolicy {
                                        process: c.process_name.clone(),
                                        app_path: c.app_path.clone(),
                                        remote_ip: "*".into(),
                                        direction: c.direction.clone(),
                                        action: "deny".into(),
                                        ttl: None,
                                    });
                                    ui.close_menu();
                                }
                                let deny_ip =
                                    ui.add_enabled(is_admin, egui::Button::new(s.ctx_deny_ip));
                                if !is_admin {
                                    deny_ip.clone().on_hover_text(s.pol_need_admin_edit);
                                }
                                if deny_ip.clicked() {
                                    *action_slot = Some(RowAction::SavePolicy {
                                        process: c.process_name.clone(),
                                        app_path: c.app_path.clone(),
                                        remote_ip: normalize_ip(&c.remote_addr),
                                        direction: c.direction.clone(),
                                        action: "deny".into(),
                                        ttl: None,
                                    });
                                    ui.close_menu();
                                }
                                if c.proto.starts_with("TCP") && c.status == "ESTABLISHED" {
                                    if ui
                                        .button(RichText::new(s.ctx_kill_tcp).color(p.warning))
                                        .clicked()
                                    {
                                        *action_slot = Some(RowAction::KillTcp {
                                            local_addr: c.local_addr.clone(),
                                            local_port: c.local_port,
                                            remote_addr: c.remote_addr.clone(),
                                            remote_port: c.remote_port,
                                        });
                                        ui.close_menu();
                                    }
                                }
                                if let Some(pid) = c.pid {
                                    if ui
                                        .button(RichText::new(format!("{} (PID {pid})", s.ctx_kill_proc)).color(p.danger))
                                        .clicked()
                                    {
                                        *action_slot = Some(RowAction::TerminatePid(
                                            pid,
                                            c.process_name.clone(),
                                        ));
                                        ui.close_menu();
                                    }
                                }
                            });
                        };

                        row.col(|ui| {
                            let (rtxt, rcol) = risk_badge_style(risk.level, p, s);
                            let tip = if risk.reasons.is_empty() {
                                risk.signature.label().to_string()
                            } else {
                                format!("{}\n{}", risk.signature.label(), risk.reasons.join("\n"))
                            };
                            let r = ui
                                .add(
                                    egui::Label::new(RichText::new(rtxt).color(rcol).strong().size(11.0))
                                        .sense(egui::Sense::click()),
                                )
                                .on_hover_text(tip);
                            attach_ctx(r, &mut pending_action);
                        });
                        row.col(|ui| {
                            let r = ui.add(
                                egui::Label::new(RichText::new(dir_text).color(dir_color).strong().size(11.0))
                                    .sense(egui::Sense::click()),
                            );
                            attach_ctx(r, &mut pending_action);
                        });
                        row.col(|ui| {
                            let r = ui.add(
                                egui::Label::new(RichText::new(&c.proto).monospace().color(p.text_secondary).size(11.5))
                                    .sense(egui::Sense::click()),
                            );
                            attach_ctx(r, &mut pending_action);
                        });
                        row.col(|ui| {
                            let r = ui.add(
                                egui::Label::new(RichText::new(&c.status).monospace().color(status_color).size(11.0))
                                    .sense(egui::Sense::click()),
                            );
                            attach_ctx(r, &mut pending_action);
                        });
                        row.col(|ui| {
                            let r = ui.add(
                                egui::Label::new(RichText::new(&proc_display).color(p.text_primary).size(11.5))
                                    .truncate()
                                    .sense(egui::Sense::click()),
                            );
                            let r = if !c.app_path.is_empty() {
                                r.on_hover_text(&c.app_path)
                            } else {
                                r
                            };
                            attach_ctx(r, &mut pending_action);
                        });
                        row.col(|ui| {
                            let remote_display = if !domain.is_empty() {
                                format!("{domain} ({remote_ep})")
                            } else {
                                remote_ep.clone()
                            };
                            let r = ui.add(
                                egui::Label::new(
                                    RichText::new(&remote_display)
                                        .monospace()
                                        .color(p.rx)
                                        .size(11.5),
                                )
                                .truncate()
                                .sense(egui::Sense::click()),
                            );
                            let r = if !domain.is_empty() {
                                r.on_hover_text(format!("{domain}\n{remote_ep}"))
                            } else {
                                r
                            };
                            attach_ctx(r, &mut pending_action);
                        });
                        row.col(|ui| {
                            let r = ui.add(
                                egui::Label::new(RichText::new(loc_label).color(p.text_secondary).size(11.5))
                                    .truncate()
                                    .sense(egui::Sense::click()),
                            );
                            attach_ctx(r, &mut pending_action);
                        });
                        row.col(|ui| {
                            let r = ui.add(
                                egui::Label::new(RichText::new(isp).color(p.text_muted).size(11.0))
                                    .truncate()
                                    .sense(egui::Sense::click()),
                            );
                            attach_ctx(r, &mut pending_action);
                        });
                        row.col(|ui| {
                            let r = ui.add(
                                egui::Label::new(RichText::new(local_ep).monospace().color(p.text_muted).size(11.0))
                                    .truncate()
                                    .sense(egui::Sense::click()),
                            );
                            attach_ctx(r, &mut pending_action);
                        });
                        row.col(|ui| {
                            let (flow_text, col) = if !c.traffic_measured {
                                (s.flow_unmeasured.to_string(), p.text_muted)
                            } else if c.rx_rate > 0.0 || c.tx_rate > 0.0 {
                                (
                                    format!(
                                        "↓{} ↑{}",
                                        format_rate_compact(c.rx_rate, unit),
                                        format_rate_compact(c.tx_rate, unit)
                                    ),
                                    if c.rx_rate > 0.0 { p.rx } else { p.tx },
                                )
                            } else if c.rx_bytes > 0 || c.tx_bytes > 0 {
                                (
                                    format!(
                                        "{} / {}",
                                        format_bytes(c.rx_bytes),
                                        format_bytes(c.tx_bytes)
                                    ),
                                    p.text_secondary,
                                )
                            } else {
                                ("0".into(), p.text_muted)
                            };
                            ui.add(
                                egui::Label::new(
                                    RichText::new(flow_text).monospace().color(col).size(11.0),
                                )
                                .truncate(),
                            )
                            .on_hover_text(if c.traffic_measured {
                                if c.proto.eq_ignore_ascii_case("TCP6") {
                                    "IPv6 TCP EStats"
                                } else {
                                    "IPv4 TCP EStats"
                                }
                            } else {
                                s.flow_unmeasured_hint
                            });
                        });
                        row.col(|ui| {
                            if !c.process_name.is_empty() && c.process_name != "-" {
                                ui.spacing_mut().item_spacing.x = 4.0;
                                if ui
                                    .small_button(
                                        RichText::new(s.sec_btn_track).color(p.accent).size(10.5),
                                    )
                                    .on_hover_text(s.sec_btn_track_hint)
                                    .clicked()
                                {
                                    pending_action = Some(RowAction::TrackApp {
                                        app_path: c.app_path.clone(),
                                        process_name: c.process_name.clone(),
                                    });
                                }
                                let allow_btn = ui.add_enabled(
                                    is_admin,
                                    egui::Button::new(
                                        RichText::new(s.btn_allow).color(p.success).size(10.5),
                                    ),
                                );
                                allow_btn.clone().on_hover_text(if is_admin {
                                    s.btn_allow
                                } else {
                                    s.pol_need_admin_edit
                                });
                                if allow_btn.clicked() {
                                    pending_action = Some(RowAction::SavePolicy {
                                        process: c.process_name.clone(),
                                        app_path: c.app_path.clone(),
                                        remote_ip: normalize_ip(&c.remote_addr),
                                        direction: c.direction.clone(),
                                        action: "allow".into(),
                                        ttl: None,
                                    });
                                }
                                let deny_btn = ui.add_enabled(
                                    is_admin,
                                    egui::Button::new(
                                        RichText::new(s.btn_deny).color(p.danger).size(10.5),
                                    ),
                                );
                                deny_btn.clone().on_hover_text(if is_admin {
                                    s.ctx_deny_perm
                                } else {
                                    s.pol_need_admin_edit
                                });
                                if deny_btn.clicked() {
                                    pending_action = Some(RowAction::SavePolicy {
                                        process: c.process_name.clone(),
                                        app_path: c.app_path.clone(),
                                        remote_ip: "*".into(),
                                        direction: c.direction.clone(),
                                        action: "deny".into(),
                                        ttl: None,
                                    });
                                }
                                let deny_ip_btn = ui.add_enabled(
                                    is_admin,
                                    egui::Button::new(
                                        RichText::new(s.btn_deny_ip).color(p.warning).size(10.5),
                                    ),
                                );
                                deny_ip_btn.clone().on_hover_text(if is_admin {
                                    s.ctx_deny_ip
                                } else {
                                    s.pol_need_admin_edit
                                });
                                if deny_ip_btn.clicked() {
                                    pending_action = Some(RowAction::SavePolicy {
                                        process: c.process_name.clone(),
                                        app_path: c.app_path.clone(),
                                        remote_ip: normalize_ip(&c.remote_addr),
                                        direction: c.direction.clone(),
                                        action: "deny".into(),
                                        ttl: None,
                                    });
                                }
                            }
                        });
                    });
                });
            });
        });

        let mut ui_action = None;
        if let Some(act) = pending_action {
            match act {
                RowAction::RevealInExplorer(path) => {
                    let _ = Command::new("explorer.exe")
                        .arg(format!("/select,{path}"))
                        .spawn();
                }
                RowAction::CopyText(text, label) => {
                    ui.ctx().copy_text(text);
                    self.toast(label);
                }
                RowAction::FilterProcess(proc_name) => {
                    self.search = proc_name;
                }
                RowAction::SavePolicy {
                    process,
                    app_path,
                    remote_ip,
                    direction,
                    action,
                    ttl,
                } => {
                    let dir = if direction.eq_ignore_ascii_case("IN") { "in" } else { "out" };
                    let scope = if remote_ip == "*" || remote_ip.is_empty() {
                        "app"
                    } else {
                        remote_ip.as_str()
                    };
                    match engine.remember_rule(
                        &process,
                        &app_path,
                        &remote_ip,
                        dir,
                        &action,
                        ttl,
                        "native-ui-quick-action",
                    ) {
                        Ok(_) => self.toast(format!("{process} ({action} {scope})")),
                        Err(e) => self.toast(e),
                    }
                }
                RowAction::KillTcp {
                    local_addr,
                    local_port,
                    remote_addr,
                    remote_port,
                } => match kill_tcp_connection(&local_addr, local_port, &remote_addr, remote_port) {
                    Ok(()) => self.toast(format!("TCP closed -> {remote_addr}")),
                    Err(e) => self.toast(e),
                },
                RowAction::TerminatePid(pid, proc_name) => match terminate_process(pid) {
                    Ok(()) => self.toast(format!("Terminated {proc_name} (PID {pid})")),
                    Err(e) => self.toast(e),
                },
                RowAction::TrackApp {
                    app_path,
                    process_name,
                } => {
                    ui_action = Some(ConnectionsUiAction::TrackApp {
                        app_path,
                        process_name,
                    });
                }
            }
        }
        ui_action
    }
}

pub enum ConnectionsUiAction {
    TrackApp {
        app_path: String,
        process_name: String,
    },
}

enum RowAction {
    RevealInExplorer(String),
    CopyText(String, String),
    FilterProcess(String),
    SavePolicy {
        process: String,
        app_path: String,
        remote_ip: String,
        direction: String,
        action: String,
        ttl: Option<i64>,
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
}

fn status_rank(s: &str) -> u8 {
    match s {
        "ESTABLISHED" => 0,
        "SYN_SENT" | "SYN_RECV" => 1,
        "LISTEN" => 2,
        "CLOSE_WAIT" => 3,
        "TIME_WAIT" => 4,
        "UNCONN" => 5,
        _ => 6,
    }
}
