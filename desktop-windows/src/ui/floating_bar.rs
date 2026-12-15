//! Independent deferred Always-on-Top Desktop Floating Speed Bar (Light/Dark + i18n synced).

use crate::control::{floating_viewport_id, SharedAppControl, FLOATING_BAR_TITLE};
use crate::ui::format::format_rate;
use crate::ui::i18n::tr;
use crate::ui::theme::{apply_theme, palette};
use crate::ui::waveform::draw_mini_sparkline;
use eframe::egui::{
    self, Color32, CornerRadius, FontId, Pos2, Rect, RichText, Stroke, StrokeKind, Vec2,
    ViewportBuilder, ViewportCommand, WindowLevel,
};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

pub fn register_floating_bar_viewport(ctx: &egui::Context, control: Arc<SharedAppControl>) {
    let compact = control.floating_compact.load(Ordering::Relaxed);
    let visible = control.is_floating_visible();
    let size = floating_bar_size(compact);

    let builder = ViewportBuilder::default()
        .with_title(FLOATING_BAR_TITLE)
        .with_inner_size(size)
        .with_min_inner_size(Vec2::new(220.0, 36.0))
        .with_max_inner_size(Vec2::new(400.0, 72.0))
        .with_decorations(false)
        .with_resizable(false)
        .with_transparent(true)
        .with_taskbar(false)
        .with_visible(visible)
        .with_window_level(WindowLevel::AlwaysOnTop);

    ctx.show_viewport_deferred(floating_viewport_id(), builder, move |vctx, _class| {
        let _ = control.refresh_float_hwnd();

        if vctx.input(|i| i.viewport().close_requested()) {
            vctx.send_viewport_cmd(ViewportCommand::CancelClose);
            control.set_floating_visible(false);
            return;
        }

        if !control.is_floating_visible() {
            vctx.send_viewport_cmd(ViewportCommand::Visible(false));
            return;
        }

        let theme = control.theme();
        let p = palette(theme);
        let s = tr(control.lang());
        if vctx.style().visuals.dark_mode != theme.is_dark() {
            apply_theme(vctx, theme);
        }

        let is_compact = control.floating_compact.load(Ordering::Relaxed);
        let opacity = control.floating_opacity.load(Ordering::Relaxed);
        let unit = control.rate_unit();
        let paused = control.is_paused();
        let target_size = floating_bar_size(is_compact);

        let cur_rect = vctx.input(|i| i.screen_rect());
        if (cur_rect.width() - target_size.x).abs() > 2.0
            || (cur_rect.height() - target_size.y).abs() > 2.0
        {
            vctx.send_viewport_cmd(ViewportCommand::InnerSize(target_size));
        }

        let frame_data = control.engine.ui_frame();
        let rx_rate = frame_data
            .latest
            .as_ref()
            .map(|snap| snap.aggregate.rx_rate)
            .unwrap_or(0.0);
        let tx_rate = frame_data
            .latest
            .as_ref()
            .map(|snap| snap.aggregate.tx_rate)
            .unwrap_or(0.0);
        let conn_count = frame_data
            .latest
            .as_ref()
            .map(|snap| snap.connections.len())
            .unwrap_or(0);

        let panel_frame = egui::Frame::NONE.fill(Color32::TRANSPARENT);
        egui::CentralPanel::default()
            .frame(panel_frame)
            .show(vctx, |ui| {
                let full_rect = ui.max_rect();
                let pill_rect = full_rect.shrink(1.0);
                let painter = ui.painter();

                let (r, g, b) = p.float_bg_rgb;
                let bg = Color32::from_rgba_unmultiplied(r, g, b, opacity);
                let border = Color32::from_rgba_unmultiplied(
                    p.accent.r(),
                    p.accent.g(),
                    p.accent.b(),
                    if theme.is_dark() { 130 } else { 170 },
                );
                painter.rect_filled(pill_rect, CornerRadius::same(11), bg);
                painter.rect_stroke(
                    pill_rect,
                    CornerRadius::same(11),
                    Stroke::new(1.2_f32, border),
                    StrokeKind::Inside,
                );

                let btn_area_w = 54.0;
                let drag_rect = Rect::from_min_max(
                    pill_rect.min,
                    Pos2::new(pill_rect.right() - btn_area_w, pill_rect.bottom()),
                );
                let drag_resp = ui.interact(
                    drag_rect,
                    ui.id().with("floating_drag_zone"),
                    egui::Sense::click_and_drag(),
                );
                if drag_resp.drag_started_by(egui::PointerButton::Primary) {
                    vctx.send_viewport_cmd(ViewportCommand::StartDrag);
                }
                if drag_resp.double_clicked() {
                    control.show_main_window();
                }

                drag_resp.context_menu(|ui| {
                    ui.label(RichText::new(s.float_title).strong().color(p.accent));
                    ui.separator();
                    if ui.button(s.float_open_main).clicked() {
                        control.show_main_window();
                        ui.close_menu();
                    }
                    let mode_lbl = if is_compact { s.float_to_wave } else { s.float_to_compact };
                    if ui.button(mode_lbl).clicked() {
                        control
                            .floating_compact
                            .store(!is_compact, Ordering::Relaxed);
                        ui.close_menu();
                    }
                    if ui
                        .button(format!("{} ({})", s.float_toggle_unit, unit.label()))
                        .clicked()
                    {
                        control.toggle_unit();
                        ui.close_menu();
                    }
                    ui.separator();
                    ui.menu_button(s.float_opacity, |ui| {
                        if ui.selectable_label(opacity >= 230, "92%").clicked() {
                            control.floating_opacity.store(235, Ordering::Relaxed);
                            ui.close_menu();
                        }
                        if ui
                            .selectable_label(opacity >= 180 && opacity < 230, "78%")
                            .clicked()
                        {
                            control.floating_opacity.store(200, Ordering::Relaxed);
                            ui.close_menu();
                        }
                        if ui.selectable_label(opacity < 180, "62%").clicked() {
                            control.floating_opacity.store(160, Ordering::Relaxed);
                            ui.close_menu();
                        }
                    });
                    ui.separator();
                    if ui.button(s.float_hide).clicked() {
                        control.set_floating_visible(false);
                        ui.close_menu();
                    }
                    if ui.button(s.float_quit).clicked() {
                        control.quit_app();
                        ui.close_menu();
                    }
                });

                let dot_color = if paused { p.warning } else { p.success };
                let dot_center = Pos2::new(pill_rect.left() + 13.0, pill_rect.center().y);
                painter.circle_filled(
                    dot_center,
                    5.2,
                    Color32::from_rgba_unmultiplied(
                        dot_color.r(),
                        dot_color.g(),
                        dot_color.b(),
                        48,
                    ),
                );
                painter.circle_filled(dot_center, 3.2, dot_color);

                if is_compact {
                    let rx_txt = format!("↓ {}", format_rate(rx_rate, unit));
                    let tx_txt = format!("↑ {}", format_rate(tx_rate, unit));
                    painter.text(
                        Pos2::new(pill_rect.left() + 25.0, pill_rect.center().y),
                        egui::Align2::LEFT_CENTER,
                        rx_txt,
                        FontId::monospace(12.0),
                        p.rx,
                    );
                    painter.text(
                        Pos2::new(pill_rect.left() + 106.0, pill_rect.center().y),
                        egui::Align2::LEFT_CENTER,
                        tx_txt,
                        FontId::monospace(12.0),
                        p.tx,
                    );
                } else {
                    let rx_txt = format!("↓ {}", format_rate(rx_rate, unit));
                    let tx_txt = format!("↑ {}", format_rate(tx_rate, unit));
                    painter.text(
                        Pos2::new(pill_rect.left() + 24.0, pill_rect.top() + 17.0),
                        egui::Align2::LEFT_CENTER,
                        rx_txt,
                        FontId::monospace(13.0),
                        p.rx,
                    );
                    painter.text(
                        Pos2::new(pill_rect.left() + 24.0, pill_rect.top() + 38.0),
                        egui::Align2::LEFT_CENTER,
                        tx_txt,
                        FontId::monospace(13.0),
                        p.tx,
                    );

                    let spark_rect = Rect::from_min_max(
                        Pos2::new(pill_rect.left() + 136.0, pill_rect.top() + 10.0),
                        Pos2::new(pill_rect.right() - btn_area_w - 6.0, pill_rect.bottom() - 18.0),
                    );
                    painter.rect_filled(spark_rect, CornerRadius::same(4), p.bg_chart);
                    draw_mini_sparkline(
                        painter,
                        spark_rect.shrink(2.0),
                        &frame_data.rx_series,
                        &frame_data.tx_series,
                        p,
                    );

                    painter.text(
                        Pos2::new(spark_rect.center().x, pill_rect.bottom() - 9.0),
                        egui::Align2::CENTER_CENTER,
                        format!("{conn_count} {} · {}", s.geo_conns_unit, s.float_drag_hint),
                        FontId::proportional(9.5),
                        p.text_muted,
                    );
                }

                let div_x = pill_rect.right() - btn_area_w + 2.0;
                painter.line_segment(
                    [
                        Pos2::new(div_x, pill_rect.top() + 8.0),
                        Pos2::new(div_x, pill_rect.bottom() - 8.0),
                    ],
                    Stroke::new(1.0_f32, p.border_subtle),
                );

                let btn_rect = Rect::from_min_max(
                    Pos2::new(div_x + 4.0, pill_rect.top() + 4.0),
                    Pos2::new(pill_rect.right() - 4.0, pill_rect.bottom() - 4.0),
                );
                ui.allocate_new_ui(egui::UiBuilder::new().max_rect(btn_rect), |ui| {
                    ui.with_layout(
                        egui::Layout::centered_and_justified(egui::Direction::LeftToRight),
                        |ui| {
                            ui.spacing_mut().item_spacing.x = 2.0;
                            ui.spacing_mut().button_padding = Vec2::new(4.0, 2.0);
                            if ui
                                .add(
                                    egui::Button::new(RichText::new("⤢").color(p.accent).size(12.0))
                                        .frame(false),
                                )
                                .on_hover_text(s.float_open_main)
                                .clicked()
                            {
                                control.show_main_window();
                            }
                            if ui
                                .add(
                                    egui::Button::new(
                                        RichText::new("×").color(p.text_primary).size(13.0),
                                    )
                                    .frame(false),
                                )
                                .on_hover_text(s.float_hide)
                                .clicked()
                            {
                                control.set_floating_visible(false);
                            }
                        },
                    );
                });
            });

        // ~6 fps is enough for RX/TX readout while the bar is alone on the desktop.
        vctx.request_repaint_after(Duration::from_millis(160));
    });
}

fn floating_bar_size(compact: bool) -> Vec2 {
    if compact {
        Vec2::new(236.0, 38.0)
    } else {
        Vec2::new(348.0, 56.0)
    }
}
