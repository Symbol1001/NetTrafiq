//! Crisp, theme-aware GPU vector icons (uniform 1.6px stroke, zero emoji dependency).

use eframe::egui::{self, Color32, Pos2, Rect, Shape, Stroke, Vec2};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IconKind {
    Globe,
    Links,
    Shield,
    NetworkCard,
    BarChart,
    Firewall,
    Sun,
    Moon,
    Pin,
    Pause,
    Play,
    Download,
    Refresh,
    Folder,
    Alert,
    /// Privilege / elevation (key silhouette).
    Key,
}

/// Paint a crisp vector icon centered inside `rect` with consistent stroke width.
pub fn paint_icon(painter: &egui::Painter, rect: Rect, kind: IconKind, color: Color32) {
    let c = rect.center();
    let r = (rect.width().min(rect.height()) * 0.44).max(4.0);
    let stroke = Stroke::new(1.5_f32, color);

    match kind {
        IconKind::Globe => {
            painter.circle_stroke(c, r, stroke);
            painter.line_segment(
                [Pos2::new(c.x - r, c.y), Pos2::new(c.x + r, c.y)],
                stroke,
            );
            painter.line_segment(
                [Pos2::new(c.x, c.y - r), Pos2::new(c.x, c.y + r)],
                stroke,
            );
            let rx = r * 0.48;
            let pts_l = [
                Pos2::new(c.x, c.y - r),
                Pos2::new(c.x - rx, c.y - r * 0.45),
                Pos2::new(c.x - rx, c.y + r * 0.45),
                Pos2::new(c.x, c.y + r),
            ];
            let pts_r = [
                Pos2::new(c.x, c.y - r),
                Pos2::new(c.x + rx, c.y - r * 0.45),
                Pos2::new(c.x + rx, c.y + r * 0.45),
                Pos2::new(c.x, c.y + r),
            ];
            painter.add(Shape::line(pts_l.to_vec(), stroke));
            painter.add(Shape::line(pts_r.to_vec(), stroke));
        }
        IconKind::Links => {
            let p1 = Pos2::new(c.x - r * 0.5, c.y + r * 0.35);
            let p2 = Pos2::new(c.x + r * 0.5, c.y - r * 0.35);
            painter.line_segment([p1, p2], stroke);
            painter.circle_stroke(p1, r * 0.36, stroke);
            painter.circle_stroke(p2, r * 0.36, stroke);
        }
        IconKind::Shield | IconKind::Firewall => {
            let pts = vec![
                Pos2::new(c.x, c.y - r),
                Pos2::new(c.x + r * 0.85, c.y - r * 0.55),
                Pos2::new(c.x + r * 0.72, c.y + r * 0.35),
                Pos2::new(c.x, c.y + r),
                Pos2::new(c.x - r * 0.72, c.y + r * 0.35),
                Pos2::new(c.x - r * 0.85, c.y - r * 0.55),
                Pos2::new(c.x, c.y - r),
            ];
            painter.add(Shape::line(pts, stroke));
            if matches!(kind, IconKind::Shield) {
                // Checkmark inside shield
                painter.add(Shape::line(
                    vec![
                        Pos2::new(c.x - r * 0.32, c.y + r * 0.02),
                        Pos2::new(c.x - r * 0.05, c.y + r * 0.30),
                        Pos2::new(c.x + r * 0.38, c.y - r * 0.25),
                    ],
                    stroke,
                ));
            } else {
                // Horizontal firewall brick lines
                painter.line_segment(
                    [Pos2::new(c.x - r * 0.45, c.y), Pos2::new(c.x + r * 0.45, c.y)],
                    stroke,
                );
            }
        }
        IconKind::NetworkCard => {
            let box_r = Rect::from_center_size(c, Vec2::new(r * 1.85, r * 1.35));
            painter.rect_stroke(box_r, 2.5, stroke, egui::StrokeKind::Inside);
            painter.circle_filled(Pos2::new(box_r.left() + r * 0.45, c.y), 1.5, color);
            painter.circle_filled(Pos2::new(box_r.left() + r * 0.9, c.y), 1.5, color);
            painter.line_segment(
                [
                    Pos2::new(box_r.right() - r * 0.6, c.y),
                    Pos2::new(box_r.right() - r * 0.25, c.y),
                ],
                stroke,
            );
        }
        IconKind::BarChart => {
            let base = c.y + r * 0.85;
            let xs = [c.x - r * 0.65, c.x, c.x + r * 0.65];
            let hs = [r * 0.7, r * 1.45, r * 1.05];
            for (x, h) in xs.into_iter().zip(hs) {
                painter.line_segment([Pos2::new(x, base), Pos2::new(x, base - h)], Stroke::new(2.2_f32, color));
            }
        }
        IconKind::Sun => {
            painter.circle_stroke(c, r * 0.46, stroke);
            for i in 0..8 {
                let ang = (i as f32) * std::f32::consts::FRAC_PI_4;
                let (s, cs) = ang.sin_cos();
                painter.line_segment(
                    [
                        Pos2::new(c.x + cs * r * 0.72, c.y + s * r * 0.72),
                        Pos2::new(c.x + cs * r, c.y + s * r),
                    ],
                    stroke,
                );
            }
        }
        IconKind::Moon => {
            // Crescent arc
            let mut pts = Vec::with_capacity(14);
            for i in 0..=12 {
                let t = -0.35 + (i as f32 / 12.0) * 4.5;
                pts.push(Pos2::new(c.x + t.cos() * r * 0.85, c.y + t.sin() * r * 0.85));
            }
            painter.add(Shape::line(pts, stroke));
        }
        IconKind::Pin => {
            painter.circle_stroke(Pos2::new(c.x, c.y - r * 0.3), r * 0.42, stroke);
            painter.line_segment(
                [Pos2::new(c.x, c.y + r * 0.12), Pos2::new(c.x, c.y + r * 0.9)],
                stroke,
            );
        }
        IconKind::Pause => {
            let dx = r * 0.35;
            painter.line_segment(
                [Pos2::new(c.x - dx, c.y - r * 0.7), Pos2::new(c.x - dx, c.y + r * 0.7)],
                Stroke::new(2.0_f32, color),
            );
            painter.line_segment(
                [Pos2::new(c.x + dx, c.y - r * 0.7), Pos2::new(c.x + dx, c.y + r * 0.7)],
                Stroke::new(2.0_f32, color),
            );
        }
        IconKind::Play => {
            let pts = vec![
                Pos2::new(c.x - r * 0.45, c.y - r * 0.7),
                Pos2::new(c.x + r * 0.72, c.y),
                Pos2::new(c.x - r * 0.45, c.y + r * 0.7),
                Pos2::new(c.x - r * 0.45, c.y - r * 0.7),
            ];
            painter.add(Shape::line(pts, stroke));
        }
        IconKind::Download => {
            painter.line_segment(
                [Pos2::new(c.x, c.y - r * 0.8), Pos2::new(c.x, c.y + r * 0.35)],
                stroke,
            );
            painter.add(Shape::line(
                vec![
                    Pos2::new(c.x - r * 0.45, c.y - r * 0.05),
                    Pos2::new(c.x, c.y + r * 0.4),
                    Pos2::new(c.x + r * 0.45, c.y - r * 0.05),
                ],
                stroke,
            ));
            painter.line_segment(
                [Pos2::new(c.x - r * 0.7, c.y + r * 0.8), Pos2::new(c.x + r * 0.7, c.y + r * 0.8)],
                stroke,
            );
        }
        IconKind::Refresh => {
            let mut pts = Vec::with_capacity(14);
            for i in 0..=11 {
                let ang = -0.6 + (i as f32 / 11.0) * 5.0;
                pts.push(Pos2::new(c.x + ang.cos() * r * 0.78, c.y + ang.sin() * r * 0.78));
            }
            painter.add(Shape::line(pts, stroke));
        }
        IconKind::Folder => {
            let pts = vec![
                Pos2::new(c.x - r * 0.85, c.y - r * 0.55),
                Pos2::new(c.x - r * 0.15, c.y - r * 0.55),
                Pos2::new(c.x + r * 0.05, c.y - r * 0.25),
                Pos2::new(c.x + r * 0.85, c.y - r * 0.25),
                Pos2::new(c.x + r * 0.85, c.y + r * 0.65),
                Pos2::new(c.x - r * 0.85, c.y + r * 0.65),
                Pos2::new(c.x - r * 0.85, c.y - r * 0.55),
            ];
            painter.add(Shape::line(pts, stroke));
        }
        IconKind::Alert => {
            let pts = vec![
                Pos2::new(c.x, c.y - r * 0.85),
                Pos2::new(c.x + r * 0.85, c.y + r * 0.75),
                Pos2::new(c.x - r * 0.85, c.y + r * 0.75),
                Pos2::new(c.x, c.y - r * 0.85),
            ];
            painter.add(Shape::line(pts, stroke));
            painter.line_segment(
                [Pos2::new(c.x, c.y - r * 0.22), Pos2::new(c.x, c.y + r * 0.25)],
                stroke,
            );
            painter.circle_filled(Pos2::new(c.x, c.y + r * 0.5), 1.2, color);
        }
        IconKind::Key => {
            painter.circle_stroke(Pos2::new(c.x - r * 0.35, c.y), r * 0.42, stroke);
            painter.line_segment(
                [
                    Pos2::new(c.x + r * 0.05, c.y),
                    Pos2::new(c.x + r * 0.9, c.y),
                ],
                stroke,
            );
            painter.line_segment(
                [
                    Pos2::new(c.x + r * 0.55, c.y),
                    Pos2::new(c.x + r * 0.55, c.y + r * 0.4),
                ],
                stroke,
            );
            painter.line_segment(
                [
                    Pos2::new(c.x + r * 0.78, c.y),
                    Pos2::new(c.x + r * 0.78, c.y + r * 0.28),
                ],
                stroke,
            );
        }
    }
}

/// Allocate an inline icon widget and paint it cleanly.
pub fn inline_icon(ui: &mut egui::Ui, kind: IconKind, size: f32, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), egui::Sense::hover());
    paint_icon(ui.painter(), rect, kind, color);
}
