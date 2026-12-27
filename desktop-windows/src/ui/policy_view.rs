//! Firewall PolicyEngine rules & New App Alerts management tab (Light/Dark + i18n).

use crate::api::{DesktopEngine, NewAppAlert};
use crate::policy::PolicyRule;
use crate::ui::i18n::Strings;
use crate::ui::table_layout::{flex_table, ColSpec};
use crate::ui::theme::{aligned_row, card_frame_for, centered_header_cell, pill_badge_for, ThemePalette};
use eframe::egui::{self, RichText};

pub struct PolicyViewState {
    pub new_process: String,
    pub new_app_path: String,
    pub new_cidr: String,
    pub new_domain: String,
    pub new_direction: String,
    pub new_action: String,
    pub new_note: String,
    pub feedback: Option<String>,
}

impl Default for PolicyViewState {
    fn default() -> Self {
        Self {
            new_process: String::new(),
            new_app_path: String::new(),
            new_cidr: "*".into(),
            new_domain: String::new(),
            new_direction: "out".into(),
            new_action: "allow".into(),
            new_note: String::new(),
            feedback: None,
        }
    }
}

impl PolicyViewState {
    pub fn show(
        &mut self,
        ui: &mut egui::Ui,
        engine: &DesktopEngine,
        alerts: &[NewAppAlert],
        p: ThemePalette,
        s: &Strings,
    ) {
        let (summary, rules, enforce) = engine.policy_overview();
        let is_admin = enforce.is_admin;

        // Top status: always linked to Defender unless NETTRAFIQ_ENFORCE=0 (no enable checkbox)
        aligned_row(ui, 28.0, |ui| {
            let mode_col = if enforce.enforce_enabled { p.success } else { p.accent };
            let mode_txt = if enforce.enforce_enabled {
                s.pol_active_fw
            } else {
                s.pol_record_only
            };
            pill_badge_for(ui, mode_txt, mode_col, p.mode);

            if !is_admin {
                pill_badge_for(ui, s.sec_non_admin, p.warning, p.mode);
                ui.label(
                    RichText::new(s.pol_need_admin_edit)
                        .color(p.warning)
                        .size(11.0),
                );
            }
            if !enforce.windows_firewall_on {
                ui.add(
                    egui::Label::new(
                        RichText::new(format!("⚠ {}", s.pol_fw_os_off))
                            .color(p.danger)
                            .strong()
                            .size(11.0),
                    )
                    .sense(egui::Sense::hover()),
                )
                .on_hover_text(s.pol_fw_os_off_hint);
            }

            // Explicit labels: policy DB rules ≠ Windows Firewall NetTrafiq_* count ≠ seen apps.
            ui.label(
                RichText::new(format!(
                    "{} {}（{} {}）· {} {} · {} {}",
                    s.pol_stats_policy,
                    summary.rules_total,
                    s.pol_stats_active,
                    summary.rules_active,
                    s.pol_stats_firewall,
                    enforce.applied_rules,
                    s.pol_stats_seen,
                    summary.seen_apps
                ))
                .color(p.text_secondary)
                .size(12.0),
            );
            if let Some(ref fb) = self.feedback {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    pill_badge_for(ui, fb, p.success, p.mode);
                });
            }
        });
        ui.label(
            RichText::new(s.pol_scope_note)
                .color(p.text_muted)
                .size(11.0),
        );

        ui.add_space(6.0);

        // Recent new app alerts section (if any)
        if !alerts.is_empty() {
            card_frame_for(p).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!("{} ({})", s.pol_new_alerts, alerts.len()))
                            .strong()
                            .color(p.warning)
                            .size(13.0),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.small_button(s.pol_mark_all_read).clicked() {
                            engine.dismiss_alerts();
                        }
                    });
                });
                ui.add_space(4.0);
                egui::ScrollArea::vertical().max_height(105.0).show(ui, |ui| {
                    for a in alerts.iter().take(12) {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(&a.process_name).strong().color(p.text_primary).size(12.0));
                            ui.label(RichText::new(&a.direction).monospace().color(p.accent).size(11.0));
                            ui.label(RichText::new(&a.remote_addr).monospace().color(p.text_muted).size(11.0));
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                let deny = ui.add_enabled(
                                    is_admin,
                                    egui::Button::new(RichText::new(s.btn_deny).color(p.danger)).small(),
                                );
                                if !is_admin {
                                    deny.clone().on_hover_text(s.pol_need_admin_edit);
                                }
                                if deny.clicked() {
                                    self.feedback = Some(match engine.remember_rule(
                                        &a.process_name,
                                        &a.app_path,
                                        "*",
                                        if a.direction.eq_ignore_ascii_case("IN") { "in" } else { "out" },
                                        "deny",
                                        None,
                                        "alert-quick-deny",
                                    ) {
                                        Ok(_) => format!("Denied app {}", a.process_name),
                                        Err(e) => e,
                                    });
                                }
                                let a15 = ui.add_enabled(
                                    is_admin,
                                    egui::Button::new(RichText::new("15m").color(p.warning)).small(),
                                );
                                if !is_admin {
                                    a15.clone().on_hover_text(s.pol_need_admin_edit);
                                }
                                if a15.clicked() {
                                    self.feedback = Some(match engine.remember_rule(
                                        &a.process_name,
                                        &a.app_path,
                                        &a.remote_addr,
                                        if a.direction.eq_ignore_ascii_case("IN") { "in" } else { "out" },
                                        "allow",
                                        Some(900),
                                        "alert-quick-allow-15m",
                                    ) {
                                        Ok(_) => format!("Allowed 15m: {}", a.process_name),
                                        Err(e) => e,
                                    });
                                }
                                let allow = ui.add_enabled(
                                    is_admin,
                                    egui::Button::new(RichText::new(s.btn_allow).color(p.success)).small(),
                                );
                                if !is_admin {
                                    allow.clone().on_hover_text(s.pol_need_admin_edit);
                                }
                                if allow.clicked() {
                                    self.feedback = Some(match engine.remember_rule(
                                        &a.process_name,
                                        &a.app_path,
                                        &a.remote_addr,
                                        if a.direction.eq_ignore_ascii_case("IN") { "in" } else { "out" },
                                        "allow",
                                        None,
                                        "alert-quick-allow",
                                    ) {
                                        Ok(_) => format!("Allowed {}", a.process_name),
                                        Err(e) => e,
                                    });
                                }
                            });
                        });
                    }
                });
            });
            ui.add_space(6.0);
        }

        // Quick Add Rule Bar (uniform 26px control height + vertical center alignment)
        card_frame_for(p).show(ui, |ui| {
            const CTRL_H: f32 = 26.0;
            ui.allocate_ui_with_layout(
                egui::vec2(ui.available_width(), CTRL_H + 2.0),
                egui::Layout::left_to_right(egui::Align::Center),
                |ui| {
                    ui.spacing_mut().interact_size.y = CTRL_H;
                    ui.spacing_mut().button_padding = egui::vec2(8.0, 4.0);
                    ui.spacing_mut().item_spacing.x = 8.0;

                    ui.label(RichText::new(s.pol_add_rule).strong().color(p.text_primary));
                    ui.add_sized(
                        [145.0, CTRL_H],
                        egui::TextEdit::singleline(&mut self.new_process)
                            .hint_text(s.pol_col_proc)
                            .vertical_align(egui::Align::Center),
                    );
                    ui.add_sized(
                        [180.0, CTRL_H],
                        egui::TextEdit::singleline(&mut self.new_app_path)
                            .hint_text(s.pol_col_path)
                            .vertical_align(egui::Align::Center),
                    );
                    ui.add_sized(
                        [115.0, CTRL_H],
                        egui::TextEdit::singleline(&mut self.new_cidr)
                            .hint_text(s.pol_col_cidr)
                            .vertical_align(egui::Align::Center),
                    );
                    ui.add_sized(
                        [130.0, CTRL_H],
                        egui::TextEdit::singleline(&mut self.new_domain)
                            .hint_text(s.pol_domain_hint)
                            .vertical_align(egui::Align::Center),
                    );
                    egui::ComboBox::from_id_salt("policy_dir")
                        .selected_text(&self.new_direction)
                        .width(66.0)
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut self.new_direction, "out".into(), "out");
                            ui.selectable_value(&mut self.new_direction, "in".into(), "in");
                            ui.selectable_value(&mut self.new_direction, "both".into(), "both");
                        });
                    egui::ComboBox::from_id_salt("policy_act")
                        .selected_text(&self.new_action)
                        .width(72.0)
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut self.new_action, "allow".into(), "allow");
                            ui.selectable_value(&mut self.new_action, "deny".into(), "deny");
                            ui.selectable_value(&mut self.new_action, "ask".into(), "ask");
                        });
                    let save = ui.add_enabled(
                        is_admin,
                        egui::Button::new(s.pol_save_rule).min_size(egui::vec2(92.0, CTRL_H)),
                    );
                    if !is_admin {
                        save.clone().on_hover_text(s.pol_need_admin_edit);
                    }
                    if save.clicked() {
                        if self.new_process.trim().is_empty() && self.new_app_path.trim().is_empty() {
                            self.feedback = Some("Process name or path required".into());
                        } else {
                            let rule = PolicyRule {
                                id: String::new(),
                                app_path: self.new_app_path.trim().into(),
                                process_name: self.new_process.trim().into(),
                                remote_cidr: self.new_cidr.trim().into(),
                                remote_domain: self.new_domain.trim().trim_end_matches('.').to_ascii_lowercase(),
                                direction: self.new_direction.clone(),
                                action: self.new_action.clone(),
                                ttl_sec: None,
                                created_at: 0.0,
                                expires_at: None,
                                note: self.new_note.trim().into(),
                                enabled: true,
                            };
                            self.feedback = Some(match engine.upsert_rule(rule) {
                                Ok(_) => "Rule saved".into(),
                                Err(e) => e,
                            });
                            if self.feedback.as_deref() == Some("Rule saved") {
                                self.new_process.clear();
                                self.new_app_path.clear();
                                self.new_cidr = "*".into();
                                self.new_domain.clear();
                                self.new_note.clear();
                            }
                        }
                    }
                },
            );
        });

        ui.add_space(6.0);

        let mut to_delete: Option<String> = None;
        let mut to_toggle: Option<PolicyRule> = None;
        let avail_w = ui.available_width();
        let avail_h = ui.available_height().max(150.0);

        egui::Frame::new()
            .fill(p.bg_panel)
            .stroke(egui::Stroke::new(1.0_f32, p.border_subtle))
            .corner_radius(egui::CornerRadius::same(2))
            .inner_margin(egui::Margin::same(4))
            .show(ui, |ui| {
                let inner_w = (avail_w - 14.0).max(200.0);
                let inner_h = (avail_h - 14.0).max(130.0);
                ui.set_min_width(inner_w);
                egui::ScrollArea::horizontal()
                    .id_salt("policy_table_hscroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.set_min_width(inner_w);
                        const POLICY_COLS: &[ColSpec] = &[
                            ColSpec::fixed(72.0, 54.0),   // action
                            ColSpec::fixed(64.0, 48.0),   // dir
                            ColSpec::flex(1.0, 100.0),    // proc
                            ColSpec::flex(1.4, 120.0),    // path
                            ColSpec::fixed(135.0, 90.0),  // cidr
                            ColSpec::flex(1.0, 80.0),     // note
                            ColSpec::fixed(130.0, 110.0), // manage
                        ];
                        flex_table(ui, "policy_table", inner_w, POLICY_COLS)
                            .striped(true)
                            .resizable(true)
                            .auto_shrink([false, false])
                            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                            .min_scrolled_height(inner_h)
                            .max_scroll_height(inner_h)
                            .header(26.0, |mut header| {
                        for h in [
                            s.pol_col_action,
                            s.pol_col_dir,
                            s.pol_col_proc,
                            s.pol_col_path,
                            s.pol_col_cidr,
                            s.pol_col_note,
                            s.pol_col_manage,
                        ] {
                            header.col(|ui| {
                                centered_header_cell(ui, h, p);
                            });
                        }
                    })
                    .body(|body| {
                        body.rows(26.0, rules.len(), |mut row| {
                            let r = &rules[row.index()];
                            row.col(|ui| {
                                let col = match r.action.as_str() {
                                    "allow" => p.success,
                                    "deny" => p.danger,
                                    _ => p.warning,
                                };
                                ui.label(
                                    RichText::new(r.action.to_ascii_uppercase())
                                        .color(col)
                                        .strong()
                                        .size(11.0),
                                );
                            });
                            row.col(|ui| {
                                ui.label(RichText::new(&r.direction).monospace().color(p.accent).size(11.0));
                            });
                            row.col(|ui| {
                                let txt = if r.process_name.is_empty() { "*" } else { &r.process_name };
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(txt).color(p.text_primary).size(11.5),
                                    )
                                    .truncate(),
                                )
                                .on_hover_text(txt);
                            });
                            row.col(|ui| {
                                let txt = if r.app_path.is_empty() { "-" } else { &r.app_path };
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(txt).monospace().color(p.text_muted).size(10.5),
                                    )
                                    .truncate(),
                                )
                                .on_hover_text(txt);
                            });
                            row.col(|ui| {
                                let cidr = if r.remote_cidr.is_empty() { "*" } else { &r.remote_cidr };
                                let txt = if !r.remote_domain.is_empty() {
                                    if cidr == "*" {
                                        r.remote_domain.clone()
                                    } else {
                                        format!("{} ({})", r.remote_domain, cidr)
                                    }
                                } else {
                                    cidr.to_string()
                                };
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(&txt).monospace().color(p.text_secondary).size(11.0),
                                    )
                                    .truncate(),
                                )
                                .on_hover_text(&txt);
                            });
                            row.col(|ui| {
                                ui.add(
                                    egui::Label::new(RichText::new(&r.note).color(p.text_muted).size(11.0))
                                        .truncate(),
                                )
                                .on_hover_text(&r.note);
                            });
                            row.col(|ui| {
                                ui.add_enabled_ui(is_admin, |ui| {
                                    let mut enabled = r.enabled;
                                    if ui.checkbox(&mut enabled, s.pol_enabled).changed() {
                                        let mut updated = r.clone();
                                        updated.enabled = enabled;
                                        to_toggle = Some(updated);
                                    }
                                    if ui
                                        .small_button(RichText::new(s.pol_delete).color(p.danger))
                                        .clicked()
                                    {
                                        to_delete = Some(r.id.clone());
                                    }
                                });
                            });
                        });
                    });
                });
            });

        if let Some(updated) = to_toggle {
            if let Err(e) = engine.upsert_rule(updated) {
                self.feedback = Some(e);
            }
        }
        if let Some(id) = to_delete {
            match engine.delete_rule(&id) {
                Ok(_) => {}
                Err(e) => self.feedback = Some(e),
            }
        }
    }
}
