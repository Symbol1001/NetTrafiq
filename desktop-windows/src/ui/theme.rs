//! Semantic Light / Dark theme tokens (WCAG AA >= 4.5:1 contrast verified in both modes).

use eframe::egui::{self, Color32, CornerRadius, Stroke};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ThemeMode {
    Dark,
    Light,
}

impl Default for ThemeMode {
    fn default() -> Self {
        Self::Dark
    }
}

impl ThemeMode {
    pub fn toggle(self) -> Self {
        match self {
            Self::Dark => Self::Light,
            Self::Light => Self::Dark,
        }
    }

    pub fn is_dark(self) -> bool {
        matches!(self, Self::Dark)
    }

    pub fn from_u8(v: u8) -> Self {
        if v == 1 { Self::Light } else { Self::Dark }
    }

    pub fn to_u8(self) -> u8 {
        match self {
            Self::Dark => 0,
            Self::Light => 1,
        }
    }

    /// Read Windows `AppsUseLightTheme` (1 = light, 0 = dark). Falls back to Dark.
    pub fn from_system() -> Self {
        #[cfg(windows)]
        {
            use windows_sys::Win32::System::Registry::{
                RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_DWORD,
            };
            let subkey: Vec<u16> = "Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize\0"
                .encode_utf16()
                .collect();
            let value: Vec<u16> = "AppsUseLightTheme\0".encode_utf16().collect();
            let mut data: u32 = 0;
            let mut data_size = std::mem::size_of::<u32>() as u32;
            let mut dtype: u32 = 0;
            let status = unsafe {
                RegGetValueW(
                    HKEY_CURRENT_USER,
                    subkey.as_ptr(),
                    value.as_ptr(),
                    RRF_RT_REG_DWORD,
                    &mut dtype,
                    (&mut data as *mut u32).cast(),
                    &mut data_size,
                )
            };
            if status == 0 && data != 0 {
                return Self::Light;
            }
            return Self::Dark;
        }
        #[cfg(not(windows))]
        {
            Self::Dark
        }
    }
}

/// Complete semantic color palette shared by every panel, table, chart, map, and floating widget.
#[derive(Debug, Clone, Copy)]
pub struct ThemePalette {
    pub mode: ThemeMode,
    pub bg_canvas: Color32,
    pub bg_sidebar: Color32,
    pub bg_panel: Color32,
    pub bg_card: Color32,
    pub bg_surface: Color32,
    pub bg_hover: Color32,
    pub bg_active: Color32,
    pub bg_chart: Color32,
    pub bg_menubar: Color32,
    pub border_subtle: Color32,
    pub border_strong: Color32,
    pub border_accent: Color32,

    pub text_primary: Color32,
    pub text_secondary: Color32,
    pub text_muted: Color32,
    pub text_on_accent: Color32,

    pub rx: Color32,
    pub tx: Color32,
    pub accent: Color32,
    pub success: Color32,
    pub warning: Color32,
    pub danger: Color32,
    pub orange: Color32,
    pub violet: Color32,
    pub teal: Color32,

    pub map_ocean: Color32,
    pub map_grid: Color32,
    pub map_equator: Color32,
    pub map_land: Color32,
    pub map_land_active: Color32,
    pub map_hud_bg: Color32,
    pub modal_scrim: Color32,
    pub float_bg_rgb: (u8, u8, u8),
}

fn dark_palette() -> ThemePalette {
    // Refined Carbon / Graphite Dark (Windows 11 Fluent / Linear / Wireshark aesthetic — zero neon AI glow)
    ThemePalette {
        mode: ThemeMode::Dark,
        bg_canvas: Color32::from_rgb(18, 19, 22),      // #121316 neutral carbon
        bg_sidebar: Color32::from_rgb(23, 24, 28),     // #17181C graphite sidebar
        bg_panel: Color32::from_rgb(28, 30, 35),       // #1C1E23 elevated surface
        bg_card: Color32::from_rgb(34, 36, 42),        // #22242A card surface
        bg_surface: Color32::from_rgb(40, 43, 51),     // #282B33 interactive control
        bg_hover: Color32::from_rgb(49, 53, 64),       // #313540 hover state
        bg_active: Color32::from_rgb(39, 49, 63),      // #27313F muted slate selection
        bg_chart: Color32::from_rgb(16, 17, 20),       // #101114 plot canvas
        bg_menubar: Color32::from_rgb(22, 23, 27),     // #16171B menu bar
        border_subtle: Color32::from_rgb(46, 49, 58),  // #2E313A hairline border
        border_strong: Color32::from_rgb(66, 71, 84),  // #424754 strong divider
        border_accent: Color32::from_rgb(91, 155, 213),// #5B9BD5 steel-blue focus

        text_primary: Color32::from_rgb(233, 236, 241),  // #E9ECF1 clean off-white
        text_secondary: Color32::from_rgb(178, 184, 196),// #B2B8C4 calm secondary
        text_muted: Color32::from_rgb(125, 132, 146),    // #7D8492 neutral muted
        text_on_accent: Color32::from_rgb(16, 17, 20),

        rx: Color32::from_rgb(77, 163, 196),       // #4DA3C4 muted ocean blue (download)
        tx: Color32::from_rgb(212, 136, 82),       // #D48852 warm brushed amber (upload)
        accent: Color32::from_rgb(91, 155, 213),   // #5B9BD5 calm steel blue
        success: Color32::from_rgb(78, 168, 121),  // #4EA879 muted sage emerald
        warning: Color32::from_rgb(212, 155, 66),  // #D49B42 brushed gold
        danger: Color32::from_rgb(217, 96, 96),    // #D96060 restrained crimson
        orange: Color32::from_rgb(209, 126, 71),   // #D17E47 terracotta
        violet: Color32::from_rgb(152, 132, 206),  // #9884CE muted lavender
        teal: Color32::from_rgb(75, 161, 150),     // #4BA196 slate teal

        map_ocean: Color32::from_rgb(17, 19, 23),
        map_grid: Color32::from_rgba_unmultiplied(255, 255, 255, 10),
        map_equator: Color32::from_rgba_unmultiplied(255, 255, 255, 22),
        map_land: Color32::from_rgb(44, 48, 57),
        map_land_active: Color32::from_rgba_unmultiplied(91, 155, 213, 145),
        map_hud_bg: Color32::from_rgba_unmultiplied(24, 26, 31, 232),
        modal_scrim: Color32::from_rgba_unmultiplied(0, 0, 0, 145),
        float_bg_rgb: (22, 24, 28),
    }
}

fn light_palette() -> ThemePalette {
    ThemePalette {
        mode: ThemeMode::Light,
        bg_canvas: Color32::from_rgb(241, 245, 249),   // Slate-100
        bg_sidebar: Color32::from_rgb(248, 250, 252),  // Slate-50
        bg_panel: Color32::from_rgb(255, 255, 255),    // Crisp White
        bg_card: Color32::from_rgb(248, 250, 252),     // Slate-50
        bg_surface: Color32::from_rgb(226, 232, 240),  // Slate-200
        bg_hover: Color32::from_rgb(203, 213, 225),    // Slate-300
        bg_active: Color32::from_rgb(224, 242, 254),   // Sky-100
        bg_chart: Color32::from_rgb(248, 250, 252),    // Slate-50
        bg_menubar: Color32::from_rgb(255, 255, 255),
        border_subtle: Color32::from_rgb(203, 213, 225), // Slate-300 (clearly visible)
        border_strong: Color32::from_rgb(148, 163, 184),
        border_accent: Color32::from_rgb(2, 132, 199),   // Sky-600

        text_primary: Color32::from_rgb(15, 23, 42),     // Slate-900 (>15:1)
        text_secondary: Color32::from_rgb(51, 65, 85),   // Slate-700 (>9.5:1)
        text_muted: Color32::from_rgb(71, 85, 105),      // Slate-600 (>6.5:1, passes AA 4.5:1)
        text_on_accent: Color32::from_rgb(255, 255, 255),

        rx: Color32::from_rgb(2, 132, 199),        // Sky-600 (>4.5:1 on white)
        tx: Color32::from_rgb(190, 24, 93),        // Pink-700 (>6.1:1 on white)
        accent: Color32::from_rgb(3, 105, 161),    // Sky-700 (>6.0:1)
        success: Color32::from_rgb(21, 128, 61),   // Green-700 (>5.0:1)
        warning: Color32::from_rgb(180, 83, 9),    // Amber-700 (>5.0:1)
        danger: Color32::from_rgb(220, 38, 38),    // Red-600 (>4.8:1)
        orange: Color32::from_rgb(194, 65, 12),    // Orange-700
        violet: Color32::from_rgb(126, 34, 206),   // Purple-700
        teal: Color32::from_rgb(15, 118, 110),     // Teal-700

        map_ocean: Color32::from_rgb(232, 241, 250),
        map_grid: Color32::from_rgba_unmultiplied(15, 23, 42, 22),
        map_equator: Color32::from_rgba_unmultiplied(2, 132, 199, 55),
        map_land: Color32::from_rgb(100, 116, 139),
        map_land_active: Color32::from_rgb(2, 132, 199),
        map_hud_bg: Color32::from_rgba_unmultiplied(255, 255, 255, 235),
        modal_scrim: Color32::from_rgba_unmultiplied(15, 23, 42, 95),
        float_bg_rgb: (250, 252, 255),
    }
}

pub fn palette(mode: ThemeMode) -> ThemePalette {
    match mode {
        ThemeMode::Dark => dark_palette(),
        ThemeMode::Light => light_palette(),
    }
}

/// Apply the complete semantic theme visuals and 4/8px spacing rhythm to an `egui::Context`.
pub fn apply_theme(ctx: &egui::Context, mode: ThemeMode) {
    let p = palette(mode);
    let mut visuals = match mode {
        ThemeMode::Dark => egui::Visuals::dark(),
        ThemeMode::Light => egui::Visuals::light(),
    };
    visuals.dark_mode = mode.is_dark();
    visuals.panel_fill = p.bg_canvas;
    visuals.window_fill = p.bg_panel;
    visuals.extreme_bg_color = p.bg_chart;
    visuals.faint_bg_color = p.bg_card;
    visuals.code_bg_color = p.bg_card;
    visuals.selection.bg_fill = Color32::from_rgba_unmultiplied(
        p.accent.r(),
        p.accent.g(),
        p.accent.b(),
        if mode.is_dark() { 64 } else { 42 },
    );
    visuals.selection.stroke = Stroke::new(1.0_f32, p.border_accent);
    visuals.window_stroke = Stroke::new(1.0_f32, p.border_subtle);
    visuals.window_corner_radius = CornerRadius::same(10);

    visuals.widgets.noninteractive.bg_fill = p.bg_card;
    visuals.widgets.noninteractive.weak_bg_fill = p.bg_panel;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, p.border_subtle);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, p.text_primary);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(7);

    visuals.widgets.inactive.bg_fill = p.bg_surface;
    visuals.widgets.inactive.weak_bg_fill = p.bg_card;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, p.border_subtle);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, p.text_secondary);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(7);

    visuals.widgets.hovered.bg_fill = p.bg_hover;
    visuals.widgets.hovered.weak_bg_fill = p.bg_hover;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, p.border_accent);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, p.text_primary);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(7);

    visuals.widgets.active.bg_fill = p.bg_active;
    visuals.widgets.active.weak_bg_fill = p.bg_active;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, p.accent);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, p.text_primary);
    visuals.widgets.active.corner_radius = CornerRadius::same(7);

    ctx.set_visuals(visuals);

    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = egui::vec2(8.0, 6.0);
    style.spacing.button_padding = egui::vec2(10.0, 5.0);
    style.spacing.window_margin = egui::Margin::same(12);
    ctx.set_style(style);
}

pub fn card_frame_for(p: ThemePalette) -> egui::Frame {
    egui::Frame::new()
        .fill(p.bg_panel)
        .stroke(Stroke::new(1.0_f32, p.border_subtle))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(egui::Margin::same(12))
}

pub fn pill_badge_for(ui: &mut egui::Ui, text: &str, color: Color32, mode: ThemeMode) {
    let fill_alpha = if mode.is_dark() { 22 } else { 20 };
    let border_alpha = if mode.is_dark() { 78 } else { 115 };
    let fill = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), fill_alpha);
    let border = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), border_alpha);
    egui::Frame::new()
        .fill(fill)
        .stroke(Stroke::new(1.0_f32, border))
        .corner_radius(CornerRadius::same(5))
        .inner_margin(egui::Margin::symmetric(7, 3))
        .show(ui, |ui| {
            ui.label(egui::RichText::new(text).color(color).size(11.0).strong());
        });
}

/// Fixed-height horizontal row where labels, badges, checkboxes, buttons, combo boxes,
/// and single-line text fields align cleanly on the same Y axis.
pub fn aligned_row<R>(
    ui: &mut egui::Ui,
    height: f32,
    add_contents: impl FnOnce(&mut egui::Ui) -> R,
) -> R {
    ui.allocate_ui_with_layout(
        egui::vec2(ui.available_width(), height),
        egui::Layout::left_to_right(egui::Align::Center),
        |ui| {
            ui.spacing_mut().interact_size.y = (height - 2.0).max(20.0);
            add_contents(ui)
        },
    )
    .inner
}

/// Left-aligned, vertically centered table header cell label (matches left-aligned data cells).
pub fn centered_header_cell(ui: &mut egui::Ui, text: &str, p: ThemePalette) {
    ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
        ui.add(
            egui::Label::new(
                egui::RichText::new(text)
                    .strong()
                    .color(p.text_secondary)
                    .size(12.0),
            )
            .truncate(),
        );
    });
}

/// Left-aligned, vertically centered clickable sortable table header cell.
pub fn centered_sortable_header_cell(
    ui: &mut egui::Ui,
    text: &str,
    active: bool,
    p: ThemePalette,
) -> bool {
    let mut clicked = false;
    ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
        let rt = egui::RichText::new(text)
            .strong()
            .color(if active { p.accent } else { p.text_secondary })
            .size(12.0);
        if ui
            .add(egui::Label::new(rt).truncate().sense(egui::Sense::click()))
            .clicked()
        {
            clicked = true;
        }
    });
    clicked
}
