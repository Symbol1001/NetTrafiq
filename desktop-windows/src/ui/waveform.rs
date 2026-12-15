//! 60fps GPU-rendered real-time RX/TX traffic waveform chart (Light & Dark theme aware).

use crate::ui::format::{format_rate, format_rate_compact, RateUnit};
use crate::ui::i18n::Strings;
use crate::ui::theme::ThemePalette;
use eframe::egui::{self, Color32, CornerRadius, FontId, Pos2, Rect, Shape, Stroke, StrokeKind, Vec2};

pub fn draw_waveform(
    ui: &mut egui::Ui,
    rx_series: &[f64],
    tx_series: &[f64],
    unit: RateUnit,
    height: f32,
    p: ThemePalette,
    s: &Strings,
) {
    let desired = Vec2::new(ui.available_width().max(160.0), height);
    let (rect, response) = ui.allocate_exact_size(desired, egui::Sense::hover());
    let painter = ui.painter_at(rect);

    painter.rect_filled(rect, CornerRadius::same(8), p.bg_chart);
    painter.rect_stroke(
        rect,
        CornerRadius::same(8),
        Stroke::new(1.0_f32, p.border_subtle),
        StrokeKind::Inside,
    );

    let plot = rect.shrink2(Vec2::new(8.0, 10.0));
    if plot.width() < 20.0 || plot.height() < 20.0 {
        return;
    }

    let max_pts = 90usize;
    let rx_slice = if rx_series.len() > max_pts {
        &rx_series[rx_series.len() - max_pts..]
    } else {
        rx_series
    };
    let tx_slice = if tx_series.len() > max_pts {
        &tx_series[tx_series.len() - max_pts..]
    } else {
        tx_series
    };

    let n = rx_slice.len().max(tx_slice.len());
    let max_val = rx_slice
        .iter()
        .chain(tx_slice.iter())
        .copied()
        .fold(1024.0_f64, f64::max)
        * 1.15;

    let grid_col = if p.mode.is_dark() {
        Color32::from_rgba_unmultiplied(148, 163, 184, 26)
    } else {
        Color32::from_rgba_unmultiplied(15, 23, 42, 24)
    };
    let grid_stroke = Stroke::new(1.0_f32, grid_col);
    for i in 0..=3 {
        let frac = i as f32 / 3.0;
        let y = plot.top() + frac * plot.height();
        painter.line_segment([Pos2::new(plot.left(), y), Pos2::new(plot.right(), y)], grid_stroke);
        if i < 3 {
            let val = max_val * (1.0 - frac as f64);
            painter.text(
                Pos2::new(plot.left() + 4.0, y + 2.0),
                egui::Align2::LEFT_TOP,
                format_rate_compact(val, unit),
                FontId::monospace(9.5),
                p.text_muted,
            );
        }
    }

    if n < 2 {
        painter.text(
            plot.center(),
            egui::Align2::CENTER_CENTER,
            s.wave_waiting,
            FontId::proportional(12.0),
            p.text_muted,
        );
        return;
    }

    let step_x = plot.width() / (max_pts.saturating_sub(1).max(1) as f32);
    let x_offset = plot.right() - ((n - 1) as f32) * step_x;

    let build_points = |series: &[f64]| -> Vec<Pos2> {
        let len = series.len();
        series
            .iter()
            .enumerate()
            .map(|(i, &v)| {
                let x = x_offset + ((i + (n - len)) as f32) * step_x;
                let norm = (v.max(0.0) / max_val).clamp(0.0, 1.0) as f32;
                let y = plot.bottom() - norm * plot.height();
                Pos2::new(x, y)
            })
            .collect()
    };

    let rx_pts = build_points(rx_slice);
    let tx_pts = build_points(tx_slice);

    let fill_a = if p.mode.is_dark() { 36 } else { 42 };
    draw_area_fill(
        &painter,
        &rx_pts,
        plot.bottom(),
        Color32::from_rgba_unmultiplied(p.rx.r(), p.rx.g(), p.rx.b(), fill_a),
    );
    draw_area_fill(
        &painter,
        &tx_pts,
        plot.bottom(),
        Color32::from_rgba_unmultiplied(p.tx.r(), p.tx.g(), p.tx.b(), fill_a.saturating_sub(8)),
    );

    if rx_pts.len() >= 2 {
        painter.add(Shape::line(rx_pts.clone(), Stroke::new(1.8_f32, p.rx)));
    }
    if tx_pts.len() >= 2 {
        painter.add(Shape::line(tx_pts.clone(), Stroke::new(1.6_f32, p.tx)));
    }

    if let Some(hover_pos) = response.hover_pos() {
        if plot.contains(hover_pos) {
            let idx_f = ((hover_pos.x - x_offset) / step_x).round();
            if idx_f >= 0.0 && (idx_f as usize) < n {
                let idx = idx_f as usize;
                let hx = x_offset + (idx as f32) * step_x;
                painter.line_segment(
                    [Pos2::new(hx, plot.top()), Pos2::new(hx, plot.bottom())],
                    Stroke::new(1.0_f32, p.border_strong),
                );
                let rx_v = rx_slice.get(idx).copied().unwrap_or(0.0);
                let tx_v = tx_slice.get(idx).copied().unwrap_or(0.0);
                if let Some(&pt) = rx_pts.get(idx) {
                    painter.circle_filled(pt, 3.2, p.rx);
                }
                if let Some(&pt) = tx_pts.get(idx) {
                    painter.circle_filled(pt, 3.2, p.tx);
                }

                let tip = format!(
                    "↓ {}   ↑ {}",
                    format_rate(rx_v, unit),
                    format_rate(tx_v, unit)
                );
                let box_w = 215.0;
                let box_h = 22.0;
                let bx = (hx + 8.0).min(plot.right() - box_w);
                let by = plot.top() + 2.0;
                let tip_rect =
                    Rect::from_min_size(Pos2::new(bx.max(plot.left()), by), Vec2::new(box_w, box_h));
                painter.rect_filled(tip_rect, CornerRadius::same(5), p.map_hud_bg);
                painter.rect_stroke(
                    tip_rect,
                    CornerRadius::same(5),
                    Stroke::new(1.0_f32, p.border_subtle),
                    StrokeKind::Inside,
                );
                painter.text(
                    tip_rect.center(),
                    egui::Align2::CENTER_CENTER,
                    tip,
                    FontId::monospace(10.5),
                    p.text_primary,
                );
            }
        }
    }
}

/// Draw a compact sparkline for the Always-on-Top Floating Speed Bar.
pub fn draw_mini_sparkline(
    painter: &egui::Painter,
    rect: Rect,
    rx_series: &[f64],
    tx_series: &[f64],
    p: ThemePalette,
) {
    let max_pts = 36usize;
    let rx_slice = if rx_series.len() > max_pts {
        &rx_series[rx_series.len() - max_pts..]
    } else {
        rx_series
    };
    let tx_slice = if tx_series.len() > max_pts {
        &tx_series[tx_series.len() - max_pts..]
    } else {
        tx_series
    };
    let n = rx_slice.len().max(tx_slice.len());
    if n < 2 || rect.width() < 12.0 || rect.height() < 8.0 {
        return;
    }

    let max_val = rx_slice
        .iter()
        .chain(tx_slice.iter())
        .copied()
        .fold(1024.0_f64, f64::max)
        * 1.1;

    let step = rect.width() / ((n - 1).max(1) as f32);
    let to_pts = |s: &[f64]| -> Vec<Pos2> {
        s.iter()
            .enumerate()
            .map(|(i, &v)| {
                let x = rect.left() + (i as f32) * step;
                let norm = (v.max(0.0) / max_val).clamp(0.0, 1.0) as f32;
                let y = rect.bottom() - norm * rect.height();
                Pos2::new(x, y)
            })
            .collect()
    };

    let rx_pts = to_pts(rx_slice);
    let tx_pts = to_pts(tx_slice);
    draw_area_fill(
        painter,
        &rx_pts,
        rect.bottom(),
        Color32::from_rgba_unmultiplied(p.rx.r(), p.rx.g(), p.rx.b(), 40),
    );
    if rx_pts.len() >= 2 {
        painter.add(Shape::line(rx_pts, Stroke::new(1.5_f32, p.rx)));
    }
    if tx_pts.len() >= 2 {
        painter.add(Shape::line(tx_pts, Stroke::new(1.3_f32, p.tx)));
    }
}

fn draw_area_fill(painter: &egui::Painter, pts: &[Pos2], bottom_y: f32, color: Color32) {
    if pts.len() < 2 {
        return;
    }
    let mut mesh = egui::Mesh::default();
    for pair in pts.windows(2) {
        let p0 = pair[0];
        let p1 = pair[1];
        let base = mesh.vertices.len() as u32;
        let top_col = color;
        let bot_col = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 4);
        mesh.colored_vertex(p0, top_col);
        mesh.colored_vertex(p1, top_col);
        mesh.colored_vertex(Pos2::new(p1.x, bottom_y), bot_col);
        mesh.colored_vertex(Pos2::new(p0.x, bottom_y), bot_col);
        mesh.add_triangle(base, base + 1, base + 2);
        mesh.add_triangle(base, base + 2, base + 3);
    }
    painter.add(Shape::mesh(mesh));
}
