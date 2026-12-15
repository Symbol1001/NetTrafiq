//! Privilege elevation hub under 安全與控管.
//! Central place to relaunch as admin / sync Deny rules to Defender via UAC,
//! and explain which features need elevation.

use crate::api::DesktopEngine;
use crate::enforce::relaunch_as_admin;
use crate::ui::i18n::Strings;
use crate::ui::theme::{aligned_row, card_frame_for, pill_badge_for, ThemePalette};
use eframe::egui::{self, CornerRadius, Pos2, Rect, RichText, Sense, Stroke, Vec2};

pub struct ElevationViewState {
    pub feedback: Option<(String, bool)>,
}

impl Default for ElevationViewState {
    fn default() -> Self {
        Self { feedback: None }
    }
}

fn wrapped_label(ui: &mut egui::Ui, text: &str, color: egui::Color32, size: f32) {
    ui.add(
        egui::Label::new(RichText::new(text).color(color).size(size))
            .wrap()
            .sense(Sense::hover()),
    );
}

fn paint_info_card(
    ui: &mut egui::Ui,
    rect: Rect,
    p: ThemePalette,
    title: &str,
    lines: &[&str],
    note: Option<&str>,
) {
    // Identical outer chrome for both columns (Frame alone would shrink to content).
    let rounding = CornerRadius::same(10);
    ui.painter()
        .rect_filled(rect, rounding, p.bg_panel);
    ui.painter().rect_stroke(
        rect,
        rounding,
        Stroke::new(1.0_f32, p.border_subtle),
        egui::StrokeKind::Inside,
    );

    let inner = rect.shrink(12.0);
    ui.allocate_new_ui(egui::UiBuilder::new().max_rect(inner), |ui| {
        ui.set_clip_rect(inner);
        ui.set_max_width(inner.width());
        ui.label(
            RichText::new(title)
                .strong()
                .color(p.text_primary)
                .size(13.0),
        );
        ui.add_space(8.0);
        for line in lines {
            wrapped_label(ui, line, p.text_secondary, 12.0);
            ui.add_space(6.0);
        }
        if let Some(note) = note {
            ui.add_space(2.0);
            wrapped_label(ui, note, p.text_muted, 11.0);
        }
    });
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
                // Status card
                card_frame_for(p).show(ui, |ui| {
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
                });

                ui.add_space(10.0);

                // Actions
                card_frame_for(p).show(ui, |ui| {
                    ui.label(
                        RichText::new(s.elev_actions_title)
                            .strong()
                            .color(p.text_primary)
                            .size(13.0),
                    );
                    ui.add_space(6.0);

                    if is_admin {
                        wrapped_label(ui, s.elev_already_admin, p.success, 12.0);
                        ui.add_space(8.0);
                        let sync_btn = egui::Button::new(
                            RichText::new(s.elev_enable_fw_uac)
                                .color(p.accent)
                                .size(12.5),
                        )
                        .min_size(egui::vec2(280.0, 30.0));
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
                            ui.add_space(4.0);
                            wrapped_label(ui, s.pol_fw_os_off_hint, p.warning, 11.0);
                        }
                    } else {
                        let primary = egui::Button::new(
                            RichText::new(s.elev_relaunch_admin)
                                .strong()
                                .color(egui::Color32::BLACK)
                                .size(13.0),
                        )
                        .fill(egui::Color32::from_rgb(220, 50, 47))
                        .corner_radius(CornerRadius::same(7))
                        .min_size(egui::vec2(280.0, 34.0));
                        if ui.add(primary).clicked() {
                            match relaunch_as_admin() {
                                Ok(()) => request_quit = true,
                                Err(e) => self.feedback = Some((e, true)),
                            }
                        }
                        ui.add_space(6.0);
                        wrapped_label(ui, s.elev_relaunch_hint, p.text_muted, 11.0);

                        ui.add_space(10.0);
                        ui.separator();
                        ui.add_space(8.0);

                        ui.label(
                            RichText::new(s.elev_uac_title)
                                .strong()
                                .color(p.text_primary)
                                .size(12.5),
                        );
                        ui.add_space(4.0);
                        wrapped_label(ui, s.elev_uac_hint, p.text_muted, 11.0);
                        ui.add_space(8.0);
                        let uac_btn = egui::Button::new(
                            RichText::new(s.elev_enable_fw_uac)
                                .color(p.warning)
                                .size(12.5),
                        )
                        .min_size(egui::vec2(280.0, 30.0));
                        if ui.add(uac_btn).clicked() {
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
                        if fw_on {
                            ui.add_space(4.0);
                            wrapped_label(ui, s.elev_fw_already_on, p.success, 11.5);
                        }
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
                });

                ui.add_space(10.0);

                // Two equal cards: same top, same width, same height (fixed rects).
                let gap = 10.0;
                let full_w = ui.available_width();
                let card_w = ((full_w - gap) * 0.5).floor().max(1.0);
                let card_h = 260.0;
                let (row_rect, _resp) =
                    ui.allocate_exact_size(Vec2::new(full_w, card_h), Sense::hover());
                let left = Rect::from_min_size(row_rect.min, Vec2::new(card_w, card_h));
                let right = Rect::from_min_size(
                    Pos2::new(row_rect.min.x + card_w + gap, row_rect.min.y),
                    Vec2::new(card_w, card_h),
                );

                paint_info_card(
                    ui,
                    left,
                    p,
                    s.elev_need_title,
                    &[
                        s.elev_need_estats,
                        s.elev_need_firewall,
                        s.elev_need_kill_tcp,
                        s.elev_need_terminate,
                    ],
                    Some(s.elev_need_note),
                );
                paint_info_card(
                    ui,
                    right,
                    p,
                    s.elev_ok_title,
                    &[s.elev_ok_monitor, s.elev_ok_intel, s.elev_ok_policy_edit],
                    None,
                );

                ui.add_space(12.0);
            });

        request_quit
    }
}
