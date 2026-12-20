//! Shared column layout for data tables: fixed short columns + weighted flex long-text columns.
//! When the available width changes beyond a threshold, egui's persisted column widths are reset
//! so the table re-optimizes for the new window size.

use eframe::egui;
use egui_extras::{Column, TableBuilder};

/// Re-apply flex widths when available width changes by more than this many points.
pub const WIDTH_RESET_THRESHOLD: f32 = 16.0;

#[derive(Debug, Clone, Copy)]
pub enum ColSpec {
    Fixed {
        width: f32,
        min: f32,
        resizable: bool,
    },
    Flex {
        weight: f32,
        min: f32,
    },
}

impl ColSpec {
    #[inline]
    pub const fn fixed(width: f32, min: f32) -> Self {
        Self::Fixed {
            width,
            min,
            resizable: true,
        }
    }

    #[inline]
    pub const fn locked(width: f32, min: f32) -> Self {
        Self::Fixed {
            width,
            min,
            resizable: false,
        }
    }

    #[inline]
    pub const fn flex(weight: f32, min: f32) -> Self {
        Self::Flex { weight, min }
    }

    #[inline]
    pub fn min(self) -> f32 {
        match self {
            Self::Fixed { min, .. } | Self::Flex { min, .. } => min,
        }
    }

    #[inline]
    pub fn resizable(self) -> bool {
        match self {
            Self::Fixed { resizable, .. } => resizable,
            Self::Flex { .. } => true,
        }
    }
}

/// Distribute `avail` across `specs`: fixed columns keep their width; flex columns share the
/// remainder by weight (each at least `min`). Total may exceed `avail` when mins do not fit —
/// callers keep horizontal scroll for that case.
pub fn compute_column_widths(avail: f32, specs: &[ColSpec], spacing: f32) -> Vec<f32> {
    let n = specs.len();
    if n == 0 {
        return Vec::new();
    }

    let spacing_total = spacing * (n.saturating_sub(1) as f32);
    let mut widths = vec![0.0_f32; n];
    let mut fixed_sum = 0.0_f32;
    let mut flex_min_sum = 0.0_f32;
    let mut flex_weight_sum = 0.0_f32;
    let mut flex_indices: Vec<usize> = Vec::new();

    for (i, spec) in specs.iter().enumerate() {
        match *spec {
            ColSpec::Fixed { width, min, .. } => {
                let w = width.max(min);
                widths[i] = w;
                fixed_sum += w;
            }
            ColSpec::Flex { weight, min } => {
                widths[i] = min;
                flex_min_sum += min;
                flex_weight_sum += weight.max(0.0);
                flex_indices.push(i);
            }
        }
    }

    if flex_indices.is_empty() {
        return widths;
    }

    let remaining = (avail - spacing_total - fixed_sum).max(0.0);
    if remaining <= flex_min_sum + f32::EPSILON {
        return widths;
    }

    let extra = remaining - flex_min_sum;
    if flex_weight_sum <= f32::EPSILON {
        let share = extra / flex_indices.len() as f32;
        for &i in &flex_indices {
            widths[i] += share;
        }
    } else {
        for &i in &flex_indices {
            let weight = match specs[i] {
                ColSpec::Flex { weight, .. } => weight.max(0.0),
                ColSpec::Fixed { .. } => 0.0,
            };
            widths[i] += extra * (weight / flex_weight_sum);
        }
    }

    widths
}

fn to_column(width: f32, spec: ColSpec) -> Column {
    Column::initial(width)
        .at_least(spec.min())
        .clip(true)
        .resizable(spec.resizable())
}

/// If `avail_w` moved beyond [`WIDTH_RESET_THRESHOLD`] since last apply, clear egui table state
/// for `id_salt` so computed initials take effect again.
pub fn maybe_reset_table_widths(ui: &mut egui::Ui, id_salt: &str, avail_w: f32) {
    let track_id = ui.id().with(id_salt).with("flex_avail_w");
    let mut should_reset = false;
    ui.data_mut(|d| {
        let prev = d.get_temp_mut_or_insert_with(track_id, || avail_w);
        if (*prev - avail_w).abs() > WIDTH_RESET_THRESHOLD {
            *prev = avail_w;
            should_reset = true;
        }
    });
    if should_reset {
        TableBuilder::new(ui).id_salt(id_salt).reset();
    }
}

/// Compute widths for `specs` and return a [`TableBuilder`] with those columns already applied.
pub fn flex_table<'a>(
    ui: &'a mut egui::Ui,
    id_salt: &'static str,
    avail_w: f32,
    specs: &[ColSpec],
) -> TableBuilder<'a> {
    maybe_reset_table_widths(ui, id_salt, avail_w);
    let spacing = ui.spacing().item_spacing.x;
    let widths = compute_column_widths(avail_w, specs, spacing);
    let mut builder = TableBuilder::new(ui).id_salt(id_salt);
    for (w, spec) in widths.iter().zip(specs.iter()) {
        builder = builder.column(to_column(*w, *spec));
    }
    builder
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flex_shares_remainder_by_weight() {
        let specs = [
            ColSpec::fixed(100.0, 80.0),
            ColSpec::flex(1.0, 50.0),
            ColSpec::flex(3.0, 50.0),
        ];
        // avail 500, spacing 0 → fixed 100, remaining 400 → mins 100, extra 300 → 75 + 225
        let w = compute_column_widths(500.0, &specs, 0.0);
        assert_eq!(w.len(), 3);
        assert!((w[0] - 100.0).abs() < 0.01);
        assert!((w[1] - 125.0).abs() < 0.01);
        assert!((w[2] - 275.0).abs() < 0.01);
    }

    #[test]
    fn narrow_keeps_flex_mins() {
        let specs = [ColSpec::fixed(100.0, 100.0), ColSpec::flex(1.0, 80.0)];
        let w = compute_column_widths(150.0, &specs, 0.0);
        assert!((w[0] - 100.0).abs() < 0.01);
        assert!((w[1] - 80.0).abs() < 0.01);
    }
}
