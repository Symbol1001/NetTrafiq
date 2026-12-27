//! 60fps GPU-rendered interactive vector world map with seamless horizontal wrapping,
//! cursor-anchored zooming, strict vertical bounds clamping, and shortest-path IN/OUT arcs.

use crate::api::{GeoLocationSummary, GeoSnapshot, WORLD_COUNTRIES_JSON};
use crate::ui::format::{format_rate_compact, RateUnit};
use crate::ui::i18n::Strings;
use crate::ui::theme::{aligned_row, ThemePalette};
use eframe::egui::{self, Color32, CornerRadius, FontId, Pos2, Rect, Shape, Stroke, StrokeKind, Vec2};
use serde::Deserialize;

const MIN_ZOOM: f32 = 1.0;
const MAX_ZOOM: f32 = 12.0;
const MAX_LAT: f64 = 82.0;
const MIN_LAT: f64 = -65.0;

#[derive(Debug, Deserialize)]
struct RawCountry {
    c: String,
    n: String,
    p: Vec<Vec<[f64; 2]>>,
}

struct CountrySegment {
    pts: Vec<(f32, f32)>,
    min_x: f32,
    max_x: f32,
    min_y: f32,
    max_y: f32,
}

struct CountryPoly {
    code: String,
    name: String,
    /// Original closed rings for hit testing (normalized [0..1, 0..1])
    rings: Vec<Vec<(f32, f32)>>,
    /// Pre-split antimeridian-safe polylines with bounding boxes for fast culled rendering
    segments: Vec<CountrySegment>,
    bbox: (f32, f32, f32, f32),
}

pub struct WorldMapWidget {
    countries: Vec<CountryPoly>,
    /// Current zoom factor [MIN_ZOOM..=MAX_ZOOM]. At 1.0 the world fills 100% of the viewport.
    pub zoom: f32,
    /// Normalized world X [0.0, 1.0) at the center of the viewport (wraps seamlessly East/West).
    pub center_x: f32,
    /// Normalized world Y [half_vis_y, 1.0 - half_vis_y] at the center of the viewport.
    pub center_y: f32,
    pub hovered_country: Option<String>,
    initial_origin_centered: bool,
    user_moved: bool,
}

impl Default for WorldMapWidget {
    fn default() -> Self {
        let parsed: Vec<RawCountry> = serde_json::from_str(WORLD_COUNTRIES_JSON).unwrap_or_default();
        let countries = parsed
            .into_iter()
            .map(|rc| {
                let mut min_x = 1.0_f32;
                let mut max_x = 0.0_f32;
                let mut min_y = 1.0_f32;
                let mut max_y = 0.0_f32;
                let mut rings = Vec::new();
                let mut segments = Vec::new();

                for raw_ring in rc.p {
                    if raw_ring.len() < 3 {
                        continue;
                    }
                    let ring: Vec<(f32, f32)> = raw_ring
                        .into_iter()
                        .map(|[lon, lat]| {
                            let (nx, ny) = lon_lat_to_norm(lon, lat);
                            min_x = min_x.min(nx);
                            max_x = max_x.max(nx);
                            min_y = min_y.min(ny);
                            max_y = max_y.max(ny);
                            (nx, ny)
                        })
                        .collect();

                    // Pre-split antimeridian jumps so Fiji/Russia never stretch across the screen
                    let mut cur: Vec<(f32, f32)> = Vec::with_capacity(ring.len());
                    let mut prev_nx: Option<f32> = None;
                    for &(nx, ny) in &ring {
                        if let Some(pnx) = prev_nx {
                            if (nx - pnx).abs() > 0.5 {
                                if cur.len() >= 2 {
                                    segments.push(make_segment(std::mem::take(&mut cur)));
                                } else {
                                    cur.clear();
                                }
                            }
                        }
                        cur.push((nx, ny));
                        prev_nx = Some(nx);
                    }
                    if cur.len() >= 2 {
                        segments.push(make_segment(cur));
                    }
                    rings.push(ring);
                }

                CountryPoly {
                    code: rc.c,
                    name: rc.n,
                    rings,
                    segments,
                    bbox: (min_x, min_y, max_x, max_y),
                }
            })
            .collect();

        Self {
            countries,
            zoom: 1.0,
            center_x: 0.5,
            center_y: 0.5,
            hovered_country: None,
            initial_origin_centered: false,
            user_moved: false,
        }
    }
}

fn make_segment(pts: Vec<(f32, f32)>) -> CountrySegment {
    let mut min_x = f32::INFINITY;
    let mut max_x = f32::NEG_INFINITY;
    let mut min_y = f32::INFINITY;
    let mut max_y = f32::NEG_INFINITY;
    for &(x, y) in &pts {
        min_x = min_x.min(x);
        max_x = max_x.max(x);
        min_y = min_y.min(y);
        max_y = max_y.max(y);
    }
    CountrySegment {
        pts,
        min_x,
        max_x,
        min_y,
        max_y,
    }
}

fn mercator_y(lat_deg: f64) -> f64 {
    let lat_rad = lat_deg.to_radians();
    (std::f64::consts::FRAC_PI_4 + lat_rad / 2.0).tan().ln()
}

/// Project (lon, lat) into normalized [0.0, 1.0] x [0.0, 1.0] Web Mercator space
/// covering latitudes [MIN_LAT..MAX_LAT] with zero dead polar margin.
pub fn lon_lat_to_norm(lon: f64, lat: f64) -> (f32, f32) {
    let x = ((lon + 180.0).rem_euclid(360.0) / 360.0) as f32;
    let clamped_lat = lat.clamp(MIN_LAT, MAX_LAT);
    let m_max = mercator_y(MAX_LAT);
    let m_min = mercator_y(MIN_LAT);
    let m = mercator_y(clamped_lat);
    let y = ((m_max - m) / (m_max - m_min)) as f32;
    (x.clamp(0.0, 1.0), y.clamp(0.0, 1.0))
}

impl WorldMapWidget {
    fn clamp_camera(&mut self) {
        self.zoom = self.zoom.clamp(MIN_ZOOM, MAX_ZOOM);
        self.center_x = self.center_x.rem_euclid(1.0);
        // Guarantee the top (0.0) and bottom (1.0) map edges NEVER pull inside the viewport
        let half_vis_y = (0.5 / self.zoom).min(0.5);
        self.center_y = self.center_y.clamp(half_vis_y, 1.0 - half_vis_y);
    }

    pub fn reset_view(&mut self) {
        self.zoom = 1.0;
        self.center_x = 0.5;
        self.center_y = 0.5;
        self.clamp_camera();
    }

    /// Reset to global 1.0x view centered horizontally on the user's origin location (if resolved).
    pub fn reset_view_on_origin(&mut self, origin_lon: Option<f64>, origin_lat: Option<f64>) {
        self.zoom = 1.0;
        if let (Some(lon), Some(lat)) = (origin_lon, origin_lat) {
            let (nx, ny) = lon_lat_to_norm(lon, lat);
            self.center_x = nx;
            self.center_y = ny;
        } else {
            self.center_x = 0.5;
            self.center_y = 0.5;
        }
        self.clamp_camera();
    }

    /// Auto-center once on the user's origin location as soon as GeoIP resolves (unless user already panned/zoomed).
    pub fn ensure_origin_centered(&mut self, origin_lon: Option<f64>, origin_lat: Option<f64>) {
        if self.initial_origin_centered || self.user_moved {
            return;
        }
        if let (Some(lon), Some(lat)) = (origin_lon, origin_lat) {
            let (nx, ny) = lon_lat_to_norm(lon, lat);
            self.center_x = nx;
            self.center_y = ny;
            self.clamp_camera();
            self.initial_origin_centered = true;
        }
    }

    pub fn focus_lon_lat(&mut self, lon: f64, lat: f64, target_zoom: f32) {
        let (nx, ny) = lon_lat_to_norm(lon, lat);
        self.zoom = target_zoom.clamp(MIN_ZOOM, MAX_ZOOM);
        self.center_x = nx;
        self.center_y = ny;
        self.user_moved = true;
        self.clamp_camera();
    }

    /// Zoom smoothly around an arbitrary screen anchor position (e.g., mouse cursor or viewport center).
    pub fn zoom_at(&mut self, factor: f32, anchor: Pos2, rect: Rect) {
        let old_zoom = self.zoom;
        let new_zoom = (old_zoom * factor).clamp(MIN_ZOOM, MAX_ZOOM);
        if (new_zoom - old_zoom).abs() < 1e-5 {
            return;
        }
        let w = rect.width().max(1.0);
        let h = rect.height().max(1.0);
        let rel_x = (anchor.x - rect.center().x) / w;
        let rel_y = (anchor.y - rect.center().y) / h;

        let anchor_wx = self.center_x + rel_x / old_zoom;
        let anchor_wy = self.center_y + rel_y / old_zoom;

        self.zoom = new_zoom;
        self.center_x = anchor_wx - rel_x / new_zoom;
        self.center_y = anchor_wy - rel_y / new_zoom;
        self.clamp_camera();
    }

    /// Pan by screen pixel delta (1:1 pixel tracking at every zoom level).
    pub fn pan_by_pixels(&mut self, delta: Vec2, rect: Rect) {
        let world_w = (rect.width() * self.zoom).max(1.0);
        let world_h = (rect.height() * self.zoom).max(1.0);
        self.center_x -= delta.x / world_w;
        self.center_y -= delta.y / world_h;
        self.clamp_camera();
    }

    fn world_to_screen(&self, wx: f32, wy: f32, rect: Rect) -> Pos2 {
        let world_w = rect.width() * self.zoom;
        let world_h = rect.height() * self.zoom;
        Pos2::new(
            rect.center().x + (wx - self.center_x) * world_w,
            rect.center().y + (wy - self.center_y) * world_h,
        )
    }

    fn screen_to_world_wrapped(&self, pos: Pos2, rect: Rect) -> (f32, f32) {
        let world_w = (rect.width() * self.zoom).max(1.0);
        let world_h = (rect.height() * self.zoom).max(1.0);
        let wx = ((pos.x - rect.center().x) / world_w + self.center_x).rem_euclid(1.0);
        let wy = ((pos.y - rect.center().y) / world_h + self.center_y).clamp(0.0, 1.0);
        (wx, wy)
    }

    /// Visible horizontal world shifts {-1, 0, +1} that intersect the viewport (ensures zero blank edges).
    fn visible_x_shifts(&self) -> Vec<f32> {
        let half_vis_x = 0.5 / self.zoom;
        let vis_min_x = self.center_x - half_vis_x;
        let vis_max_x = self.center_x + half_vis_x;
        let mut shifts = Vec::with_capacity(3);
        for s in [-1.0_f32, 0.0_f32, 1.0_f32] {
            if s + 1.0 >= vis_min_x && s <= vis_max_x {
                shifts.push(s);
            }
        }
        shifts
    }

    /// Render the interactive map. Returns `(clicked_location_key, open_geoip_modal)`.
    pub fn show(
        &mut self,
        ui: &mut egui::Ui,
        geo: &GeoSnapshot,
        unit: RateUnit,
        selected_geo_key: Option<&str>,
        p: ThemePalette,
        s: &Strings,
    ) -> (Option<String>, bool) {
        // Default center on the user's own GeoIP origin as soon as resolved
        if geo.origin.resolved {
            self.ensure_origin_centered(geo.origin.lon, geo.origin.lat);
        }

        let mut clicked_key: Option<String> = None;
        let mut open_geoip = false;
        let mut toolbar_zoom_factor: Option<f32> = None;

        // Compact borderless map toolbar
        aligned_row(ui, 24.0, |ui| {
            ui.label(
                egui::RichText::new(s.map_title)
                    .strong()
                    .color(p.text_primary)
                    .size(12.5),
            );
            ui.label(
                egui::RichText::new(format!("{:.1}x", self.zoom))
                    .monospace()
                    .color(p.text_muted)
                    .size(11.0),
            );
            if !geo.origin.label.is_empty() {
                ui.add_space(6.0);
                ui.label(
                    egui::RichText::new(&geo.origin.label)
                        .color(p.text_muted)
                        .size(11.0),
                );
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                if !geo.db_status.city_loaded {
                    if ui
                        .add(
                            egui::Button::new(
                                egui::RichText::new(s.map_install_geoip)
                                    .color(p.warning)
                                    .size(11.0),
                            )
                            .frame(false),
                        )
                        .clicked()
                    {
                        open_geoip = true;
                    }
                }
                if ui
                    .add(
                        egui::Button::new(
                            egui::RichText::new(s.map_global)
                                .color(p.text_secondary)
                                .size(11.0),
                        )
                        .frame(false),
                    )
                    .clicked()
                {
                    self.reset_view_on_origin(geo.origin.lon, geo.origin.lat);
                }
                if ui
                    .add(
                        egui::Button::new(
                            egui::RichText::new(s.map_origin)
                                .color(p.text_secondary)
                                .size(11.0),
                        )
                        .frame(false),
                    )
                    .clicked()
                {
                    if let (Some(lon), Some(lat)) = (geo.origin.lon, geo.origin.lat) {
                        self.focus_lon_lat(lon, lat, 2.8);
                    }
                }
                if ui
                    .add(
                        egui::Button::new(
                            egui::RichText::new("－").color(p.text_secondary).size(11.5),
                        )
                        .frame(false),
                    )
                    .clicked()
                {
                    toolbar_zoom_factor = Some(0.76);
                }
                if ui
                    .add(
                        egui::Button::new(
                            egui::RichText::new("＋").color(p.text_secondary).size(11.5),
                        )
                        .frame(false),
                    )
                    .clicked()
                {
                    toolbar_zoom_factor = Some(1.32);
                }
            });
        });
        ui.add_space(4.0);

        let avail = ui.available_size();
        let map_size = Vec2::new(avail.x.max(240.0), avail.y.max(240.0));
        let (rect, response) = ui.allocate_exact_size(map_size, egui::Sense::click_and_drag());

        // Apply toolbar zoom anchored to viewport center
        if let Some(factor) = toolbar_zoom_factor {
            self.user_moved = true;
            self.zoom_at(factor, rect.center(), rect);
        }

        // Handle 1:1 drag panning
        if response.dragged() {
            self.user_moved = true;
            self.pan_by_pixels(response.drag_delta(), rect);
        }

        // Handle cursor-anchored scroll-wheel zoom
        if response.hovered() {
            let scroll = ui.input(|i| i.smooth_scroll_delta.y);
            if scroll.abs() > 0.5 {
                self.user_moved = true;
                let factor = (1.0 + (scroll * 0.0045).clamp(-0.32, 0.32)).clamp(0.7, 1.4);
                let anchor = response.hover_pos().unwrap_or(rect.center());
                self.zoom_at(factor, anchor, rect);
            }
        }

        // Always enforce valid bounds before rendering
        self.clamp_camera();

        let painter = ui.painter_at(rect);

        // Ocean background (sharp edge inside split pane)
        painter.rect_filled(rect, CornerRadius::same(2), p.map_ocean);

        let shifts = self.visible_x_shifts();
        let half_vis_x = 0.5 / self.zoom;
        let half_vis_y = 0.5 / self.zoom;
        let vis_min_x = self.center_x - half_vis_x;
        let vis_max_x = self.center_x + half_vis_x;
        let vis_min_y = self.center_y - half_vis_y;
        let vis_max_y = self.center_y + half_vis_y;

        // Subtle lat/lon graticule grid across all visible wrapped tiles
        let grid_stroke = Stroke::new(1.0_f32, p.map_grid);
        let lon_step = if self.zoom >= 4.0 { 15 } else { 30 };
        for &shift in &shifts {
            for lon in (-180..180).step_by(lon_step) {
                let (nx, _) = lon_lat_to_norm(lon as f64, 0.0);
                let wx = nx + shift;
                if wx < vis_min_x - 0.02 || wx > vis_max_x + 0.02 {
                    continue;
                }
                let x = self.world_to_screen(wx, 0.5, rect).x;
                painter.line_segment(
                    [Pos2::new(x, rect.top()), Pos2::new(x, rect.bottom())],
                    grid_stroke,
                );
            }
        }
        let lat_lines: &[i32] = if self.zoom >= 4.0 {
            &[-60, -45, -30, -15, 0, 15, 30, 45, 60, 75]
        } else {
            &[-60, -30, 0, 30, 60]
        };
        for &lat in lat_lines {
            let (_, ny) = lon_lat_to_norm(0.0, lat as f64);
            if ny < vis_min_y - 0.02 || ny > vis_max_y + 0.02 {
                continue;
            }
            let y = self.world_to_screen(self.center_x, ny, rect).y;
            let stroke = if lat == 0 {
                Stroke::new(1.0_f32, p.map_equator)
            } else {
                grid_stroke
            };
            painter.line_segment(
                [Pos2::new(rect.left(), y), Pos2::new(rect.right(), y)],
                stroke,
            );
        }

        // Determine active country codes for highlight
        let mut active_codes = std::collections::HashSet::new();
        for loc in &geo.locations {
            if !loc.country_code.is_empty() {
                active_codes.insert(loc.country_code.as_str());
            }
        }

        // Wrapped hover hit-test
        self.hovered_country = None;
        let hover_world = response
            .hover_pos()
            .map(|p| self.screen_to_world_wrapped(p, rect));

        // Slightly crisper coastlines when zoomed in
        let zoom_boost = (self.zoom.sqrt() * 0.35).clamp(0.0, 0.8);
        let base_stroke = Stroke::new(0.85_f32 + zoom_boost * 0.4, p.map_land);
        let active_stroke = Stroke::new(1.2_f32 + zoom_boost * 0.5, p.map_land_active);
        let hover_stroke = Stroke::new(1.6_f32 + zoom_boost * 0.5, p.accent);

        for c in &self.countries {
            let is_active = active_codes.contains(c.code.as_str());
            let mut is_hovered = false;
            if let Some((hnx, hny)) = hover_world {
                if hnx >= c.bbox.0 && hnx <= c.bbox.2 && hny >= c.bbox.1 && hny <= c.bbox.3 {
                    for ring in &c.rings {
                        if point_in_polygon(hnx, hny, ring) {
                            is_hovered = true;
                            self.hovered_country = Some(format!("{} ({})", c.name, c.code));
                            break;
                        }
                    }
                }
            }
            let stroke = if is_hovered {
                hover_stroke
            } else if is_active {
                active_stroke
            } else {
                base_stroke
            };

            // Render across every visible horizontal tile shift with fast bbox culling
            for &shift in &shifts {
                for seg in &c.segments {
                    if seg.max_y < vis_min_y || seg.min_y > vis_max_y {
                        continue;
                    }
                    if seg.max_x + shift < vis_min_x || seg.min_x + shift > vis_max_x {
                        continue;
                    }
                    let screen_pts: Vec<Pos2> = seg
                        .pts
                        .iter()
                        .map(|&(nx, ny)| self.world_to_screen(nx + shift, ny, rect))
                        .collect();
                    if screen_pts.len() >= 2 {
                        painter.add(Shape::line(screen_pts, stroke));
                    }
                }
            }
        }

        // Origin normalized coordinates
        let origin_norm = match (geo.origin.lon, geo.origin.lat) {
            (Some(lon), Some(lat)) => Some(lon_lat_to_norm(lon, lat)),
            _ => None,
        };

        let anim_t = (ui.input(|i| i.time) as f32 * 0.45).fract();
        let mut hovered_loc: Option<(&GeoLocationSummary, Pos2)> = None;

        // Draw shortest-path curved arcs + destination nodes across visible wrapped tiles
        for loc in &geo.locations {
            let (Some(lon), Some(lat)) = (loc.lon, loc.lat) else {
                continue;
            };
            let (dst_nx, dst_ny) = lon_lat_to_norm(lon, lat);
            let is_selected = selected_geo_key == Some(loc.key.as_str());
            let is_in = loc.in_count > loc.out_count;
            let arc_col = if is_in { p.success } else { p.rx };
            let radius = (3.4 + (loc.conn_count as f32).ln_1p() * 1.6).clamp(3.5, 9.0);

            for &shift in &shifts {
                let dst_wx = dst_nx + shift;
                let dst = self.world_to_screen(dst_wx, dst_ny, rect);

                // Shortest horizontal path from origin to this tile's destination
                if let Some((orig_nx, orig_ny)) = origin_norm {
                    let mut orig_wx = orig_nx + shift;
                    let dx = dst_wx - orig_wx;
                    if dx > 0.5 {
                        orig_wx += 1.0;
                    } else if dx < -0.5 {
                        orig_wx -= 1.0;
                    }
                    let src = self.world_to_screen(orig_wx, orig_ny, rect);
                    if rect.expand(140.0).contains(src)
                        || rect.expand(140.0).contains(dst)
                        || (src.x.min(dst.x) <= rect.right() && src.x.max(dst.x) >= rect.left())
                    {
                        let pts = build_arc_points(src, dst, 22);
                        let line_col = if is_selected {
                            Color32::from_rgba_unmultiplied(arc_col.r(), arc_col.g(), arc_col.b(), 200)
                        } else {
                            Color32::from_rgba_unmultiplied(arc_col.r(), arc_col.g(), arc_col.b(), 78)
                        };
                        painter.add(Shape::line(
                            pts.clone(),
                            Stroke::new(if is_selected { 1.5_f32 } else { 0.9_f32 }, line_col),
                        ));

                        let pulse_t = if is_in { 1.0 - anim_t } else { anim_t };
                        let idx_f = pulse_t * ((pts.len() - 1) as f32);
                        let i0 = (idx_f.floor() as usize).min(pts.len() - 1);
                        let i1 = (i0 + 1).min(pts.len() - 1);
                        let frac = idx_f - (i0 as f32);
                        let pulse_pos = pts[i0].lerp(pts[i1], frac);
                        if rect.expand(8.0).contains(pulse_pos) {
                            painter.circle_filled(pulse_pos, 1.8, arc_col);
                        }
                    }
                }

                if !rect.expand(16.0).contains(dst) {
                    continue;
                }

                let dot_r = (radius * 0.72).clamp(2.4, 4.8);
                if is_selected {
                    painter.circle_stroke(dst, dot_r + 3.5, Stroke::new(1.3_f32, p.warning));
                }
                painter.circle_filled(dst, dot_r, arc_col);
                painter.circle_stroke(dst, dot_r, Stroke::new(0.8_f32, p.map_ocean));

                if let Some(hp) = response.hover_pos() {
                    if hp.distance(dst) <= (radius + 7.0) {
                        hovered_loc = Some((loc, dst));
                    }
                }
                if response.clicked() {
                    if let Some(cp) = response.interact_pointer_pos() {
                        if cp.distance(dst) <= (radius + 8.0) {
                            clicked_key = Some(loc.key.clone());
                        }
                    }
                }
            }
        }

        // Draw origin beacon on top across visible wrapped tiles
        if let Some((orig_nx, orig_ny)) = origin_norm {
            for &shift in &shifts {
                let src = self.world_to_screen(orig_nx + shift, orig_ny, rect);
                if !rect.expand(24.0).contains(src) {
                    continue;
                }
                let pulse_r = 4.5 + anim_t * 6.5;
                let pulse_a = ((1.0 - anim_t) * 90.0) as u8;
                painter.circle_stroke(
                    src,
                    pulse_r,
                    Stroke::new(
                        1.0_f32,
                        Color32::from_rgba_unmultiplied(p.accent.r(), p.accent.g(), p.accent.b(), pulse_a),
                    ),
                );
                painter.circle_filled(src, 3.6, p.accent);
                painter.circle_stroke(src, 3.6, Stroke::new(1.0_f32, p.map_ocean));
            }
        }

        // Quiet bottom-left hovered country / approx note (no floating HUD chips)
        let footer_note = if let Some(ref country) = self.hovered_country {
            format!("{country}   {}" , s.map_approx_note)
        } else {
            s.map_approx_note.to_string()
        };
        painter.text(
            Pos2::new(rect.left() + 8.0, rect.bottom() - 6.0),
            egui::Align2::LEFT_BOTTOM,
            footer_note,
            FontId::proportional(10.5),
            p.text_muted,
        );

        // Hovered city tooltip card
        if let Some((loc, anchor)) = hovered_loc {
            let title = if loc.city.is_empty() {
                loc.label.clone()
            } else {
                format!("{} · {}", loc.country, loc.city)
            };
            let line2 = format!(
                "{} {} (IN {} / OUT {}) · {} IP",
                loc.conn_count, s.geo_conns_unit, loc.in_count, loc.out_count, loc.ip_count
            );
            let line3 = if !loc.isp.is_empty() {
                format!("ISP: {}", loc.isp)
            } else {
                format!(
                    "↓{}  ↑{}",
                    format_rate_compact(loc.rx_rate, unit),
                    format_rate_compact(loc.tx_rate, unit)
                )
            };
            let box_w = 236.0;
            let box_h = 62.0;
            let tx = (anchor.x + 12.0)
                .min(rect.right() - box_w - 6.0)
                .max(rect.left() + 6.0);
            let ty = (anchor.y - box_h - 8.0).max(rect.top() + 6.0);
            let tip_rect = Rect::from_min_size(Pos2::new(tx, ty), Vec2::new(box_w, box_h));
            painter.rect_filled(tip_rect, CornerRadius::same(7), p.map_hud_bg);
            painter.rect_stroke(
                tip_rect,
                CornerRadius::same(7),
                Stroke::new(1.0_f32, p.accent),
                StrokeKind::Inside,
            );
            painter.text(
                Pos2::new(tip_rect.left() + 9.0, tip_rect.top() + 8.0),
                egui::Align2::LEFT_TOP,
                title,
                FontId::proportional(12.0),
                p.text_primary,
            );
            painter.text(
                Pos2::new(tip_rect.left() + 9.0, tip_rect.top() + 26.0),
                egui::Align2::LEFT_TOP,
                line2,
                FontId::monospace(10.5),
                p.rx,
            );
            painter.text(
                Pos2::new(tip_rect.left() + 9.0, tip_rect.top() + 43.0),
                egui::Align2::LEFT_TOP,
                line3,
                FontId::proportional(10.5),
                p.text_secondary,
            );
        }

        // Border frame
        painter.rect_stroke(
            rect,
            CornerRadius::same(8),
            Stroke::new(1.0_f32, p.border_subtle),
            StrokeKind::Inside,
        );

        (clicked_key, open_geoip)
    }
}

#[allow(dead_code)]
fn draw_hud_chip(
    painter: &egui::Painter,
    pos: Pos2,
    text: &str,
    dot_color: Color32,
    p: ThemePalette,
) {
    let galley = painter.layout_no_wrap(text.to_string(), FontId::proportional(11.0), p.text_secondary);
    let rect = Rect::from_min_size(pos, Vec2::new(galley.size().x + 24.0, 22.0));
    painter.rect_filled(rect, CornerRadius::same(6), p.map_hud_bg);
    painter.rect_stroke(
        rect,
        CornerRadius::same(6),
        Stroke::new(1.0_f32, p.border_subtle),
        StrokeKind::Inside,
    );
    painter.circle_filled(Pos2::new(rect.left() + 9.0, rect.center().y), 3.2, dot_color);
    painter.galley(Pos2::new(rect.left() + 17.0, rect.top() + 4.0), galley, p.text_secondary);
}

fn build_arc_points(src: Pos2, dst: Pos2, steps: usize) -> Vec<Pos2> {
    let mid = Pos2::new((src.x + dst.x) * 0.5, (src.y + dst.y) * 0.5);
    let dist = src.distance(dst);
    let lift = (dist * 0.22).clamp(14.0, 110.0);
    let ctrl = Pos2::new(mid.x, mid.y - lift);
    (0..=steps)
        .map(|i| {
            let t = i as f32 / steps as f32;
            let inv = 1.0 - t;
            let x = inv * inv * src.x + 2.0 * inv * t * ctrl.x + t * t * dst.x;
            let y = inv * inv * src.y + 2.0 * inv * t * ctrl.y + t * t * dst.y;
            Pos2::new(x, y)
        })
        .collect()
}

fn point_in_polygon(px: f32, py: f32, ring: &[(f32, f32)]) -> bool {
    let mut inside = false;
    let mut j = ring.len().saturating_sub(1);
    for i in 0..ring.len() {
        let (xi, yi) = ring[i];
        let (xj, yj) = ring[j];
        let intersect =
            ((yi > py) != (yj > py)) && (px < (xj - xi) * (py - yi) / ((yj - yi) + 1e-7) + xi);
        if intersect {
            inside = !inside;
        }
        j = i;
    }
    inside
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zoom_and_pan_never_expose_blank_vertical_or_horizontal_margins() {
        let mut map = WorldMapWidget::default();
        let rect = Rect::from_min_size(Pos2::new(0.0, 0.0), Vec2::new(800.0, 500.0));

        // Focus near extreme edges (Taiwan, North Pole, South America, Antimeridian)
        for &(lon, lat, z) in &[
            (121.5, 25.0, 4.0),
            (179.9, 80.0, 8.0),
            (-179.5, -62.0, 6.0),
            (0.0, 0.0, 1.0),
        ] {
            map.focus_lon_lat(lon, lat, z);
            let top_y = map.world_to_screen(map.center_x, 0.0, rect).y;
            let bot_y = map.world_to_screen(map.center_x, 1.0, rect).y;
            assert!(
                top_y <= rect.top() + 0.01,
                "blank top margin at ({lon},{lat}) z={z}: top_y={top_y}"
            );
            assert!(
                bot_y >= rect.bottom() - 0.01,
                "blank bottom margin at ({lon},{lat}) z={z}: bot_y={bot_y}"
            );
            let shifts = map.visible_x_shifts();
            assert!(!shifts.is_empty());
            let cov_left = shifts
                .iter()
                .map(|&s| map.world_to_screen(s, 0.5, rect).x)
                .fold(f32::INFINITY, f32::min);
            let cov_right = shifts
                .iter()
                .map(|&s| map.world_to_screen(s + 1.0, 0.5, rect).x)
                .fold(f32::NEG_INFINITY, f32::max);
            assert!(cov_left <= rect.left() + 0.01);
            assert!(cov_right >= rect.right() - 0.01);
        }

        // Aggressive pan & zoom-out back to 1.0 must stay clamped with zero blank area
        map.zoom_at(6.0, Pos2::new(780.0, 15.0), rect);
        map.pan_by_pixels(Vec2::new(5000.0, 5000.0), rect);
        map.zoom_at(0.1, Pos2::new(10.0, 490.0), rect);
        assert!((map.zoom - 1.0).abs() < 1e-4);
        assert!((map.center_y - 0.5).abs() < 1e-4);
    }

    #[test]
    fn default_origin_centering_moves_center_to_user_location() {
        let mut map = WorldMapWidget::default();
        let (taiwan_nx, _) = lon_lat_to_norm(121.56, 25.03);
        map.ensure_origin_centered(Some(121.56), Some(25.03));
        assert!((map.center_x - taiwan_nx).abs() < 1e-4);
        assert!((map.zoom - 1.0).abs() < 1e-4);
    }
}
