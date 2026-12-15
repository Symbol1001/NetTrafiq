//! Privilege elevation hub under 安全與控管.
//! Single panel: status → action → capability sections.

use crate::api::DesktopEngine;
use crate::enforce::relaunch_as_admin;
use crate::ui::i18n::Strings;
use crate::ui::theme::{aligned_row, card_frame_for, pill_badge_for, ThemePalette};
use eframe::egui::{self, CornerRadius, RichText, Sense};

pub struct ElevationViewState {
    pub feedback: Option<(String, bool)>,
    /// Prevents double ShellExecute if the relaunch button is clicked again.
    relaunch_started: bool,
}

impl Default for ElevationViewState {
    fn default() -> Self {
        Self {
            feedback: None,
            relaunch_started: false,
        }
    }
}

fn wrapped_label(ui: &mut egui::Ui, text: &str, color: egui::Color32, size: f32) {
    ui.add(
        egui::Label::new(RichText::new(text).color(color).size(size))
            .wrap()
            .sense(Sense::hover()),
    );
}

fn section_title(ui: &mut egui::Ui, text: &str, p: ThemePalette) {
    ui.label(
        RichText::new(text)
            .strong()
            .color(p.text_primary)
            .size(13.0),
    );
}

fn bullet_list(ui: &mut egui::Ui, lines: &[&str], color: egui::Color32) {
    for line in lines {
        wrapped_label(ui, line, color, 12.0);
        ui.add_space(4.0);
    }
}

impl ElevationViewState {
    /// Returns true when the current process should quit after a successful admin relaunch.
    pub fn show(
        &mut self,
        ui: &mut egui::Ui,
        engine: &DesktopEngine,
        p: ThemePalette,
        s: &Strings,
    ) -> bool {
        let mut request_quit = false;
        let enforce = engine.enforce.snapshot();
        let is_admin = enforce.is_admin;
        let fw_on = enforce.enforce_enabled;

        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                card_frame_for(p).show(ui, |ui| {
                    // —— 1. Status ——
                    aligned_row(ui, 30.0, |ui| {
                        ui.label(
                            RichText::new(s.elev_status_label)
                                .strong()
                                .color(p.text_primary)
                                .size(14.0),
                        );
                        ui.add_space(8.0);
                        if is_admin {
                            let lbl = if fw_on {
                                s.sec_admin_active
                            } else {
                                s.sec_admin_ready
                            };
                            pill_badge_for(
                                ui,
                                lbl,
                                if fw_on { p.success } else { p.accent },
                                p.mode,
                            );
                        } else {
                            pill_badge_for(ui, s.sec_non_admin, p.warning, p.mode);
                        }
                    });
                    if !s.elev_intro.is_empty() {
                        ui.add_space(6.0);
                        wrapped_label(ui, s.elev_intro, p.text_muted, 11.5);
                    }

                    ui.add_space(10.0);
                    ui.separator();
                    ui.add_space(10.0);

                    // —— 2. Action ——
                    section_title(ui, s.elev_actions_title, p);
                    ui.add_space(8.0);

                    if is_admin {
                        wrapped_label(ui, s.elev_already_admin, p.success, 12.0);
                        ui.add_space(10.0);
                        let sync_btn = egui::Button::new(
                            RichText::new(s.elev_sync_fw).color(p.accent).size(12.5),
                        )
                        .min_size(egui::vec2(260.0, 30.0));
                        if ui.add(sync_btn).clicked() {
                            match engine.set_active_firewall(true) {
                                Ok(enf) => {
                                    let msg = if enf.windows_firewall_on {
                                        s.elev_fw_enabled_ok.to_string()
                                    } else {
                                        s.pol_fw_enabled_but_os_off.to_string()
                                    };
                                    self.feedback = Some((msg, !enf.windows_firewall_on));
                                }
                                Err(e) => self.feedback = Some((e, true)),
                            }
                        }
                        if !enforce.windows_firewall_on {
                            ui.add_space(6.0);
                            wrapped_label(ui, s.pol_fw_os_off_hint, p.warning, 11.0);
                        }
                    } else {
                        wrapped_label(ui, s.pol_need_admin_edit, p.warning, 12.0);
                        ui.add_space(10.0);
                        let primary = egui::Button::new(
                            RichText::new(s.elev_relaunch_admin)
                                .strong()
                                .color(egui::Color32::BLACK)
                                .size(13.0),
                        )
                        .fill(egui::Color32::from_rgb(220, 50, 47))
                        .corner_radius(CornerRadius::same(7))
                        .min_size(egui::vec2(260.0, 34.0));
                        let primary = ui.add_enabled(!self.relaunch_started, primary);
                        if primary.clicked() && !self.relaunch_started {
                            self.relaunch_started = true;
                            match relaunch_as_admin() {
                                Ok(()) => request_quit = true,
                                Err(e) => {
                                    self.relaunch_started = false;
                                    self.feedback = Some((e, true));
                                }
                            }
                        }
                        ui.add_space(8.0);
                        wrapped_label(ui, s.elev_relaunch_hint, p.text_muted, 11.0);
                    }

                    if let Some((msg, is_err)) = &self.feedback {
                        ui.add_space(8.0);
                        pill_badge_for(
                            ui,
                            msg,
                            if *is_err { p.warning } else { p.success },
                            p.mode,
                        );
                    }

                    ui.add_space(10.0);
                    ui.separator();
                    ui.add_space(10.0);

                    // —— 3 + 4. Capabilities (two segments, one panel) ——
                    ui.columns(2, |cols| {
                        section_title(&mut cols[0], s.elev_need_title, p);
                        cols[0].add_space(8.0);
                        bullet_list(
                            &mut cols[0],
                            &[
                                s.elev_need_estats,
                                s.elev_need_firewall,
                                s.elev_need_kill_tcp,
                                s.elev_need_terminate,
                            ],
                            p.text_secondary,
                        );
                        cols[0].add_space(4.0);
                        wrapped_label(&mut cols[0], s.elev_need_note, p.text_muted, 11.0);

                        section_title(&mut cols[1], s.elev_ok_title, p);
                        cols[1].add_space(8.0);
                        bullet_list(
                            &mut cols[1],
                            &[s.elev_ok_monitor, s.elev_ok_intel, s.elev_ok_policy_edit],
                            p.text_secondary,
                        );
                    });
                });

                ui.add_space(12.0);
            });

        request_quit
    }
}
