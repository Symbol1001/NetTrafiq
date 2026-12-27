//! SQLite traffic history view (Hourly / Daily / Monthly) with Light/Dark GPU bar chart & i18n.

use crate::api::DesktopEngine;
use crate::storage::{AppTrafficSummary, HistoryBucket};
use crate::ui::format::format_bytes;
use crate::ui::i18n::Strings;
use crate::ui::table_layout::{flex_table, ColSpec};
use crate::ui::theme::{aligned_row, centered_header_cell, ThemePalette};
use eframe::egui::{self, CornerRadius, FontId, Pos2, Rect, RichText, Stroke, StrokeKind, Vec2};
use std::time::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HistoryMode {
    Timeline,
    TopApps,
}

pub struct HistoryViewState {
    pub mode: HistoryMode,
    pub period: &'static str,
    pub apps_today_only: bool,
    pub buckets: Vec<HistoryBucket>,
    pub top_apps: Vec<AppTrafficSummary>,
    last_refresh: Option<Instant>,
}

impl Default for HistoryViewState {
    fn default() -> Self {
        Self {
            mode: HistoryMode::Timeline,
            period: "daily",
            apps_today_only: true,
            buckets: Vec::new(),
            top_apps: Vec::new(),
            last_refresh: None,
        }
    }
}

impl HistoryViewState {
    pub fn show(&mut self, ui: &mut egui::Ui, engine: &DesktopEngine, p: ThemePalette, s: &Strings) {
        let mut need_refresh = self
            .last_refresh
            .map(|t| t.elapsed().as_secs() >= 10)
            .unwrap_or(true);

        aligned_row(ui, 26.0, |ui| {
            if ui
                .selectable_label(self.mode == HistoryMode::Timeline, s.hist_view_timeline)
                .clicked()
            {
                self.mode = HistoryMode::Timeline;
                need_refresh = true;
            }
            if ui
                .selectable_label(self.mode == HistoryMode::TopApps, s.hist_view_apps)
                .clicked()
            {
                self.mode = HistoryMode::TopApps;
                need_refresh = true;
            }
            ui.separator();

            if self.mode == HistoryMode::Timeline {
                for (code, label) in [
                    ("hourly", s.hist_hourly),
                    ("daily", s.hist_daily),
                    ("monthly", s.hist_monthly),
                ] {
                    if ui.selectable_label(self.period == code, label).clicked() {
                        self.period = code;
                        need_refresh = true;
                    }
                }
            } else {
                if ui
                    .selectable_label(self.apps_today_only, s.hist_apps_today)
                    .clicked()
                {
                    self.apps_today_only = true;
                    need_refresh = true;
                }
                if ui
                    .selectable_label(!self.apps_today_only, s.hist_apps_7d)
                    .clicked()
                {
                    self.apps_today_only = false;
                    need_refresh = true;
                }
            }
            ui.separator();
            if ui.button(s.hist_refresh).clicked() {
                need_refresh = true;
            }
        });

        if need_refresh {
            match self.mode {
                HistoryMode::Timeline => {
                    self.buckets = engine.get_history(self.period);
                }
                HistoryMode::TopApps => {
                    self.top_apps = engine.get_top_apps(self.apps_today_only, 50);
                }
            }
            self.last_refresh = Some(Instant::now());
        }

        if self.mode == HistoryMode::TopApps {
            self.show_top_apps(ui, p, s);
            return;
        }

        let sum_rx: u64 = self.buckets.iter().map(|b| b.rx_bytes).sum();
        let sum_tx: u64 = self.buckets.iter().map(|b| b.tx_bytes).sum();
        let sum_total = sum_rx.saturating_add(sum_tx);

        ui.add_space(4.0);
        aligned_row(ui, 24.0, |ui| {
            ui.label(RichText::new(s.hist_sum_rx).color(p.text_muted));
            ui.label(RichText::new(format_bytes(sum_rx)).monospace().strong().color(p.rx));
            ui.separator();
            ui.label(RichText::new(s.hist_sum_tx).color(p.text_muted));
            ui.label(RichText::new(format_bytes(sum_tx)).monospace().strong().color(p.tx));
            ui.separator();
            ui.label(RichText::new(s.hist_sum_total).color(p.text_muted));
            ui.label(RichText::new(format_bytes(sum_total)).monospace().strong().color(p.teal));
        });

        ui.add_space(8.0);
        draw_history_bars(ui, &self.buckets, 150.0, p, s);
        ui.add_space(8.0);

        let max_total = self
            .buckets
            .iter()
            .map(|b| b.total_bytes)
            .max()
            .unwrap_or(1)
            .max(1);

        let mut rev_buckets: Vec<&HistoryBucket> = self.buckets.iter().rev().collect();
        let avail_w = ui.available_width();
        let avail_h = ui.available_height().max(140.0);
        egui::Frame::new()
            .fill(p.bg_panel)
            .stroke(Stroke::new(1.0_f32, p.border_subtle))
            .corner_radius(CornerRadius::same(2))
            .inner_margin(egui::Margin::same(4))
            .show(ui, |ui| {
                let inner_w = (avail_w - 14.0).max(200.0);
                let inner_h = (avail_h - 14.0).max(120.0);
                ui.set_min_width(inner_w);
                egui::ScrollArea::horizontal()
                    .id_salt("history_table_hscroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.set_min_width(inner_w);
                        const HIST_COLS: &[ColSpec] = &[
                            ColSpec::flex(1.0, 120.0),    // period
                            ColSpec::fixed(130.0, 95.0),  // rx
                            ColSpec::fixed(130.0, 95.0),  // tx
                            ColSpec::fixed(130.0, 95.0),  // total
                            ColSpec::fixed(160.0, 120.0), // ratio
                        ];
                        flex_table(ui, "history_table", inner_w, HIST_COLS)
                            .striped(true)
                            .resizable(true)
                            .auto_shrink([false, false])
                            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                            .min_scrolled_height(inner_h)
                            .max_scroll_height(inner_h)
                            .header(26.0, |mut header| {
                        for h in [
                            s.hist_col_period,
                            s.hist_col_rx,
                            s.hist_col_tx,
                            s.hist_col_total,
                            s.hist_col_ratio,
                        ] {
                            header.col(|ui| {
                                centered_header_cell(ui, h, p);
                            });
                        }
                    })
                    .body(|body| {
                        body.rows(25.0, rev_buckets.len(), |mut row| {
                            let b = rev_buckets.get(row.index()).copied().unwrap();
                            row.col(|ui| {
                                ui.label(RichText::new(&b.period).monospace().color(p.text_primary).size(11.5));
                            });
                            row.col(|ui| {
                                ui.label(RichText::new(format_bytes(b.rx_bytes)).monospace().color(p.rx).size(11.5));
                            });
                            row.col(|ui| {
                                ui.label(RichText::new(format_bytes(b.tx_bytes)).monospace().color(p.tx).size(11.5));
                            });
                            row.col(|ui| {
                                ui.label(
                                    RichText::new(format_bytes(b.total_bytes))
                                        .monospace()
                                        .color(p.teal)
                                        .strong()
                                        .size(11.5),
                                );
                            });
                            row.col(|ui| {
                                let avail_w = (ui.available_width() - 8.0).max(40.0);
                                let (rect, _) = ui.allocate_exact_size(Vec2::new(avail_w, 12.0), egui::Sense::hover());
                                let painter = ui.painter_at(rect);
                                painter.rect_filled(rect, CornerRadius::same(3), p.bg_surface);
                                let rx_w = (b.rx_bytes as f64 / max_total as f64) as f32 * rect.width();
                                let tx_w = (b.tx_bytes as f64 / max_total as f64) as f32 * rect.width();
                                if rx_w > 0.5 {
                                    painter.rect_filled(
                                        Rect::from_min_size(rect.min, Vec2::new(rx_w, rect.height())),
                                        CornerRadius::same(2),
                                        p.rx,
                                    );
                                }
                                if tx_w > 0.5 {
                                    painter.rect_filled(
                                        Rect::from_min_size(
                                            Pos2::new(rect.left() + rx_w, rect.top()),
                                            Vec2::new(tx_w, rect.height()),
                                        ),
                                        CornerRadius::same(2),
                                        p.tx,
                                    );
                                }
                            });
                        });
                    });
                });
            });
        rev_buckets.clear();
    }

    fn show_top_apps(&self, ui: &mut egui::Ui, p: ThemePalette, s: &Strings) {
        let sum_rx: u64 = self.top_apps.iter().map(|a| a.rx_bytes).sum();
        let sum_tx: u64 = self.top_apps.iter().map(|a| a.tx_bytes).sum();
        let sum_total = sum_rx.saturating_add(sum_tx);

        ui.add_space(4.0);
        aligned_row(ui, 24.0, |ui| {
            ui.label(RichText::new(s.hist_sum_rx).color(p.text_muted));
            ui.label(RichText::new(format_bytes(sum_rx)).monospace().strong().color(p.rx));
            ui.separator();
            ui.label(RichText::new(s.hist_sum_tx).color(p.text_muted));
            ui.label(RichText::new(format_bytes(sum_tx)).monospace().strong().color(p.tx));
            ui.separator();
            ui.label(RichText::new(s.hist_sum_total).color(p.text_muted));
            ui.label(
                RichText::new(format_bytes(sum_total))
                    .monospace()
                    .strong()
                    .color(p.teal),
            );
        });

        ui.add_space(8.0);
        if self.top_apps.is_empty() {
            egui::Frame::new()
                .fill(p.bg_panel)
                .stroke(Stroke::new(1.0_f32, p.border_subtle))
                .corner_radius(CornerRadius::same(2))
                .inner_margin(egui::Margin::same(16))
                .show(ui, |ui| {
                    ui.vertical_centered(|ui| {
                        ui.label(RichText::new(s.hist_apps_empty).color(p.text_muted).size(12.5));
                    });
                });
            return;
        }

        let max_total = self
            .top_apps
            .iter()
            .map(|a| a.total_bytes)
            .max()
            .unwrap_or(1)
            .max(1);

        let avail_w = ui.available_width();
        let avail_h = ui.available_height().max(180.0);
        egui::Frame::new()
            .fill(p.bg_panel)
            .stroke(Stroke::new(1.0_f32, p.border_subtle))
            .corner_radius(CornerRadius::same(2))
            .inner_margin(egui::Margin::same(4))
            .show(ui, |ui| {
                let inner_w = (avail_w - 14.0).max(200.0);
                let inner_h = (avail_h - 14.0).max(140.0);
                ui.set_min_width(inner_w);
                egui::ScrollArea::horizontal()
                    .id_salt("history_apps_table_hscroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.set_min_width(inner_w);
                        const APP_COLS: &[ColSpec] = &[
                            ColSpec::fixed(44.0, 36.0),   // rank
                            ColSpec::flex(1.0, 180.0),    // app
                            ColSpec::fixed(125.0, 95.0),  // rx
                            ColSpec::fixed(125.0, 95.0),  // tx
                            ColSpec::fixed(125.0, 95.0),  // total
                            ColSpec::fixed(160.0, 120.0), // ratio
                        ];
                        flex_table(ui, "history_apps_table", inner_w, APP_COLS)
                            .striped(true)
                            .resizable(true)
                            .auto_shrink([false, false])
                            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                            .min_scrolled_height(inner_h)
                            .max_scroll_height(inner_h)
                            .header(26.0, |mut header| {
                                for h in [
                                    "#",
                                    s.hist_col_app,
                                    s.hist_col_rx,
                                    s.hist_col_tx,
                                    s.hist_col_total,
                                    s.hist_col_ratio,
                                ] {
                                    header.col(|ui| {
                                        centered_header_cell(ui, h, p);
                                    });
                                }
                            })
                            .body(|body| {
                                body.rows(25.0, self.top_apps.len(), |mut row| {
                                    let idx = row.index();
                                    let a = &self.top_apps[idx];
                                    row.col(|ui| {
                                        ui.label(
                                            RichText::new(format!("{}", idx + 1))
                                                .monospace()
                                                .color(p.text_muted)
                                                .size(11.5),
                                        );
                                    });
                                    row.col(|ui| {
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(&a.process_name)
                                                    .strong()
                                                    .color(p.text_primary)
                                                    .size(11.5),
                                            )
                                            .truncate(),
                                        )
                                        .on_hover_text(&a.app_path);
                                    });
                                    row.col(|ui| {
                                        ui.label(
                                            RichText::new(format_bytes(a.rx_bytes))
                                                .monospace()
                                                .color(p.rx)
                                                .size(11.5),
                                        );
                                    });
                                    row.col(|ui| {
                                        ui.label(
                                            RichText::new(format_bytes(a.tx_bytes))
                                                .monospace()
                                                .color(p.tx)
                                                .size(11.5),
                                        );
                                    });
                                    row.col(|ui| {
                                        ui.label(
                                            RichText::new(format_bytes(a.total_bytes))
                                                .monospace()
                                                .color(p.teal)
                                                .strong()
                                                .size(11.5),
                                        );
                                    });
                                    row.col(|ui| {
                                        let avail_w = (ui.available_width() - 8.0).max(40.0);
                                        let (rect, _) = ui.allocate_exact_size(
                                            Vec2::new(avail_w, 12.0),
                                            egui::Sense::hover(),
                                        );
                                        let painter = ui.painter_at(rect);
                                        painter.rect_filled(
                                            rect,
                                            CornerRadius::same(3),
                                            p.bg_surface,
                                        );
                                        let rx_w = (a.rx_bytes as f64 / max_total as f64) as f32
                                            * rect.width();
                                        let tx_w = (a.tx_bytes as f64 / max_total as f64) as f32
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
                                                    Pos2::new(rect.left() + rx_w, rect.top()),
                                                    Vec2::new(tx_w, rect.height()),
                                                ),
                                                CornerRadius::same(2),
                                                p.tx,
                                            );
                                        }
                                    });
                                });
                            });
                    });
            });
    }
}

fn draw_history_bars(
    ui: &mut egui::Ui,
    buckets: &[HistoryBucket],
    height: f32,
    p: ThemePalette,
    s: &Strings,
) {
    let desired = Vec2::new(ui.available_width().max(200.0), height);
    let (rect, response) = ui.allocate_exact_size(desired, egui::Sense::hover());
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, CornerRadius::same(2), p.bg_chart);
    painter.rect_stroke(
        rect,
        CornerRadius::same(2),
        Stroke::new(1.0_f32, p.border_subtle),
        StrokeKind::Inside,
    );

    if buckets.is_empty() {
        painter.text(
            rect.center(),
            egui::Align2::CENTER_CENTER,
            s.hist_empty,
            FontId::proportional(12.0),
            p.text_muted,
        );
        return;
    }

    let plot = rect.shrink2(Vec2::new(14.0, 14.0));
    let max_val = buckets
        .iter()
        .map(|b| b.total_bytes)
        .max()
        .unwrap_or(1)
        .max(1) as f64;
    let n = buckets.len();
    let slot_w = plot.width() / (n as f32);
    let bar_w = (slot_w * 0.68).clamp(4.0, 32.0);

    let mut hovered: Option<(&HistoryBucket, Pos2)> = None;
    for (i, b) in buckets.iter().enumerate() {
        let cx = plot.left() + (i as f32 + 0.5) * slot_w;
        let rx_h = ((b.rx_bytes as f64 / max_val) as f32) * plot.height();
        let tx_h = ((b.tx_bytes as f64 / max_val) as f32) * plot.height();

        let rx_rect = Rect::from_min_max(
            Pos2::new(cx - bar_w * 0.5, plot.bottom() - rx_h),
            Pos2::new(cx + bar_w * 0.5, plot.bottom()),
        );
        let tx_rect = Rect::from_min_max(
            Pos2::new(cx - bar_w * 0.5, plot.bottom() - rx_h - tx_h),
            Pos2::new(cx + bar_w * 0.5, plot.bottom() - rx_h),
        );
        if rx_h > 0.5 {
            painter.rect_filled(rx_rect, CornerRadius::same(2), p.rx);
        }
        if tx_h > 0.5 {
            painter.rect_filled(tx_rect, CornerRadius::same(2), p.tx);
        }
        if let Some(hp) = response.hover_pos() {
            if (hp.x - cx).abs() <= slot_w * 0.5 && plot.contains(hp) {
                hovered = Some((b, Pos2::new(cx, plot.bottom() - rx_h - tx_h)));
            }
        }
    }

    if let Some((b, anchor)) = hovered {
        let txt = format!(
            "{}  |  ↓ {}  ↑ {}",
            b.period,
            format_bytes(b.rx_bytes),
            format_bytes(b.tx_bytes)
        );
        let box_w = 270.0;
        let bx = (anchor.x - box_w * 0.5).clamp(plot.left(), (plot.right() - box_w).max(plot.left()));
        let tip = Rect::from_min_size(Pos2::new(bx, plot.top()), Vec2::new(box_w, 22.0));
        painter.rect_filled(tip, CornerRadius::same(5), p.map_hud_bg);
        painter.rect_stroke(
            tip,
            CornerRadius::same(5),
            Stroke::new(1.0_f32, p.border_subtle),
            StrokeKind::Inside,
        );
        painter.text(
            tip.center(),
            egui::Align2::CENTER_CENTER,
            txt,
            FontId::monospace(10.5),
            p.text_primary,
        );
    }
}
