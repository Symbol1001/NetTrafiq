//! Human-readable network metric formatting and Windows CJK/JP font configuration.

use eframe::egui::{self, FontData, FontDefinitions, FontFamily};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateUnit {
    BytesPerSec,
    BitsPerSec,
}

impl RateUnit {
    pub fn toggle(self) -> Self {
        match self {
            Self::BytesPerSec => Self::BitsPerSec,
            Self::BitsPerSec => Self::BytesPerSec,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::BytesPerSec => "B/s",
            Self::BitsPerSec => "bps",
        }
    }
}

pub fn format_rate(bytes_per_sec: f64, unit: RateUnit) -> String {
    let v = bytes_per_sec.max(0.0);
    match unit {
        RateUnit::BytesPerSec => {
            if v >= 1_073_741_824.0 {
                format!("{:.2} GB/s", v / 1_073_741_824.0)
            } else if v >= 1_048_576.0 {
                format!("{:.2} MB/s", v / 1_048_576.0)
            } else if v >= 1024.0 {
                format!("{:.1} KB/s", v / 1024.0)
            } else {
                format!("{:.0} B/s", v)
            }
        }
        RateUnit::BitsPerSec => {
            let bits = v * 8.0;
            if bits >= 1_000_000_000.0 {
                format!("{:.2} Gbps", bits / 1_000_000_000.0)
            } else if bits >= 1_000_000.0 {
                format!("{:.2} Mbps", bits / 1_000_000.0)
            } else if bits >= 1_000.0 {
                format!("{:.1} Kbps", bits / 1_000.0)
            } else {
                format!("{:.0} bps", bits)
            }
        }
    }
}

pub fn format_rate_compact(bytes_per_sec: f64, unit: RateUnit) -> String {
    let v = bytes_per_sec.max(0.0);
    match unit {
        RateUnit::BytesPerSec => {
            if v >= 1_073_741_824.0 {
                format!("{:.1}G/s", v / 1_073_741_824.0)
            } else if v >= 1_048_576.0 {
                format!("{:.1}M/s", v / 1_048_576.0)
            } else if v >= 1024.0 {
                format!("{:.0}K/s", v / 1024.0)
            } else {
                format!("{:.0}B/s", v)
            }
        }
        RateUnit::BitsPerSec => {
            let bits = v * 8.0;
            if bits >= 1_000_000_000.0 {
                format!("{:.1}Gb", bits / 1_000_000_000.0)
            } else if bits >= 1_000_000.0 {
                format!("{:.1}Mb", bits / 1_000_000.0)
            } else if bits >= 1_000.0 {
                format!("{:.0}Kb", bits / 1_000.0)
            } else {
                format!("{:.0}b", bits)
            }
        }
    }
}

pub fn format_bytes(bytes: u64) -> String {
    let v = bytes as f64;
    if v >= 1_099_511_627_776.0 {
        format!("{:.2} TB", v / 1_099_511_627_776.0)
    } else if v >= 1_073_741_824.0 {
        format!("{:.2} GB", v / 1_073_741_824.0)
    } else if v >= 1_048_576.0 {
        format!("{:.2} MB", v / 1_048_576.0)
    } else if v >= 1024.0 {
        format!("{:.1} KB", v / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

pub fn format_uptime(secs: f64) -> String {
    let total = secs.max(0.0) as u64;
    let d = total / 86400;
    let h = (total % 86400) / 3600;
    let m = (total % 3600) / 60;
    let s = total % 60;
    if d > 0 {
        format!("{d}d {h:02}:{m:02}:{s:02}")
    } else {
        format!("{h:02}:{m:02}:{s:02}")
    }
}

pub fn format_endpoint(addr: &str, port: Option<u16>) -> String {
    if addr.is_empty() || addr == "*" || addr == "-" {
        return match port {
            Some(p) => format!("*:{p}"),
            None => "-".into(),
        };
    }
    match port {
        Some(p) if addr.contains(':') && !addr.starts_with('[') => format!("[{addr}]:{p}"),
        Some(p) => format!("{addr}:{p}"),
        None => addr.to_string(),
    }
}

/// Configure Windows CJK (Traditional Chinese + Japanese + Simplified Chinese) + Monospace fonts.
pub fn configure_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();

    // Load CJK fallback stack so zh-TW, zh-CN, English, and Japanese all render with zero missing glyphs
    let cjk_fonts = [
        ("win_zh_tw", r"C:\Windows\Fonts\msjh.ttc"),
        ("win_ja", r"C:\Windows\Fonts\YuGothM.ttc"),
        ("win_ja_alt", r"C:\Windows\Fonts\meiryo.ttc"),
        ("win_zh_cn", r"C:\Windows\Fonts\msyh.ttc"),
    ];
    let mut loaded_ja = false;
    let mut insert_idx = 0usize;
    for (key, path) in cjk_fonts {
        if key == "win_ja_alt" && loaded_ja {
            continue;
        }
        if let Ok(bytes) = std::fs::read(path) {
            if key == "win_ja" {
                loaded_ja = true;
            }
            fonts
                .font_data
                .insert(key.to_owned(), FontData::from_owned(bytes).into());
            fonts
                .families
                .entry(FontFamily::Proportional)
                .or_default()
                .insert(insert_idx, key.to_owned());
            insert_idx += 1;
            fonts
                .families
                .entry(FontFamily::Monospace)
                .or_default()
                .push(key.to_owned());
        }
    }

    // Load crisp monospace font for tabular numbers & IP addresses
    let mono_candidates = [
        r"C:\Windows\Fonts\CascadiaMono.ttf",
        r"C:\Windows\Fonts\consola.ttf",
    ];
    for path in mono_candidates {
        if let Ok(bytes) = std::fs::read(path) {
            fonts
                .font_data
                .insert("win_mono".to_owned(), FontData::from_owned(bytes).into());
            fonts
                .families
                .entry(FontFamily::Monospace)
                .or_default()
                .insert(0, "win_mono".to_owned());
            break;
        }
    }

    // Load Windows Symbol font fallback for arrows / geometric glyphs
    if let Ok(bytes) = std::fs::read(r"C:\Windows\Fonts\seguisym.ttf") {
        fonts
            .font_data
            .insert("win_sym".to_owned(), FontData::from_owned(bytes).into());
        fonts
            .families
            .entry(FontFamily::Proportional)
            .or_default()
            .push("win_sym".to_owned());
        fonts
            .families
            .entry(FontFamily::Monospace)
            .or_default()
            .push("win_sym".to_owned());
    }

    ctx.set_fonts(fonts);
}
