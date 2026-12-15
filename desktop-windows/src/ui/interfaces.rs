//! Real-time Windows network interface table (Light/Dark + i18n).

use crate::collector::InterfaceMetrics;
use crate::ui::format::{format_bytes, format_rate, RateUnit};
use crate::ui::i18n::Strings;
use crate::ui::theme::{aligned_row, centered_header_cell, ThemePalette};
use eframe::egui::{self, RichText};
use egui_extras::{Column, TableBuilder};
use std::collections::HashMap;

pub struct InterfacesViewState {
    pub hide_virtual: bool,
    pub hide_down: bool,
}

impl Default for InterfacesViewState {
    fn default() -> Self {
        Self {
            hide_virtual: false,
            hide_down: false,
        }
    }
}

impl InterfacesViewState {
    pub fn show(
        &mut self,
        ui: &mut egui::Ui,
        interfaces: &HashMap<String, InterfaceMetrics>,
        unit: RateUnit,
        p: ThemePalette,
        s: &Strings,
    ) {
        aligned_row(ui, 26.0, |ui| {
            ui.checkbox(&mut self.hide_virtual, s.nic_hide_virtual);
            ui.checkbox(&mut self.hide_down, s.nic_only_up);
        });
        ui.add_space(4.0);

        let mut list: Vec<&InterfaceMetrics> = interfaces
            .values()
            .filter(|m| {
                if self.hide_virtual && (m.info.is_virtual || m.info.is_loopback) {
                    return false;
                }
                if self.hide_down && !m.info.is_up {
                    return false;
                }
                true
            })
            .collect();

        list.sort_by(|a, b| {
            b.info
                .is_up
                .cmp(&a.info.is_up)
                .then_with(|| a.info.is_loopback.cmp(&b.info.is_loopback))
                .then_with(|| a.info.is_virtual.cmp(&b.info.is_virtual))
                .then_with(|| {
                    (b.rx_rate + b.tx_rate)
                        .partial_cmp(&(a.rx_rate + a.tx_rate))
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
                .then_with(|| a.info.name.cmp(&b.info.name))
        });

        let avail_w = ui.available_width();
        let avail_h = ui.available_height().max(180.0);
        egui::Frame::new()
            .fill(p.bg_panel)
            .stroke(egui::Stroke::new(1.0_f32, p.border_subtle))
            .corner_radius(egui::CornerRadius::same(8))
            .inner_margin(egui::Margin::same(6))
            .show(ui, |ui| {
                let inner_w = (avail_w - 14.0).max(200.0);
                let inner_h = (avail_h - 14.0).max(160.0);
                ui.set_min_width(inner_w);
                egui::ScrollArea::horizontal()
                    .id_salt("nic_table_hscroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.set_min_width(inner_w);
                        TableBuilder::new(ui)
                            .id_salt("nic_table")
                            .striped(true)
                            .resizable(true)
                            .auto_shrink([false, false])
                            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                            .min_scrolled_height(inner_h)
                            .max_scroll_height(inner_h)
                            .column(Column::initial(185.0).at_least(110.0).clip(true).resizable(true))
                            .column(Column::initial(78.0).at_least(60.0).clip(true).resizable(true))
                            .column(Column::initial(130.0).at_least(95.0).clip(true).resizable(true))
                            .column(Column::initial(185.0).at_least(100.0).clip(true).resizable(true))
                            .column(Column::initial(138.0).at_least(105.0).clip(true).resizable(true))
                            .column(Column::initial(95.0).at_least(70.0).clip(true).resizable(true))
                            .column(Column::initial(110.0).at_least(85.0).clip(true).resizable(true))
                            .column(Column::initial(110.0).at_least(85.0).clip(true).resizable(true))
                            .column(Column::initial(160.0).at_least(120.0).clip(true).resizable(true))
                            .column(Column::remainder().at_least(90.0).clip(true))
                            .header(26.0, |mut header| {
                        for h in [
                            s.nic_col_name,
                            s.nic_col_status,
                            "IPv4",
                            "IPv6",
                            "MAC",
                            s.nic_col_speed_mtu,
                            s.nic_col_rx,
                            s.nic_col_tx,
                            s.nic_col_total,
                            s.nic_col_err,
                        ] {
                            header.col(|ui| {
                                centered_header_cell(ui, h, p);
                            });
                        }
                    })
                .body(|body| {
                    body.rows(28.0, list.len(), |mut row| {
                        let m = list[row.index()];
                        row.col(|ui| {
                            let tag = if m.info.is_loopback {
                                " [LO]"
                            } else if m.info.is_virtual {
                                " [VIRT]"
                            } else {
                                ""
                            };
                            ui.add(
                                egui::Label::new(
                                    RichText::new(format!("{}{tag}", m.info.name))
                                        .color(p.text_primary)
                                        .strong()
                                        .size(11.5),
                                )
                                .truncate(),
                            );
                        });
                        row.col(|ui| {
                            let (txt, col) = if m.info.is_up {
                                ("● UP", p.success)
                            } else {
                                ("○ DOWN", p.text_muted)
                            };
                            ui.label(RichText::new(txt).color(col).strong().size(11.0));
                        });
                        row.col(|ui| {
                            ui.add(
                                egui::Label::new(RichText::new(&m.info.ipv4).monospace().color(p.accent).size(11.5))
                                    .truncate(),
                            );
                        });
                        row.col(|ui| {
                            ui.add(
                                egui::Label::new(RichText::new(&m.info.ipv6).monospace().color(p.text_muted).size(10.5))
                                    .truncate(),
                            );
                        });
                        row.col(|ui| {
                            ui.label(RichText::new(&m.info.mac).monospace().color(p.text_secondary).size(11.0));
                        });
                        row.col(|ui| {
                            let sp = if m.info.speed_mbps >= 1000 {
                                format!("{:.1}G / {}", m.info.speed_mbps as f64 / 1000.0, m.info.mtu)
                            } else if m.info.speed_mbps > 0 {
                                format!("{}M / {}", m.info.speed_mbps, m.info.mtu)
                            } else {
                                format!("- / {}", m.info.mtu)
                            };
                            ui.label(RichText::new(sp).monospace().color(p.text_secondary).size(11.0));
                        });
                        row.col(|ui| {
                            let col = if m.rx_rate > 0.0 { p.rx } else { p.text_muted };
                            ui.label(RichText::new(format_rate(m.rx_rate, unit)).monospace().color(col).size(11.5));
                        });
                        row.col(|ui| {
                            let col = if m.tx_rate > 0.0 { p.tx } else { p.text_muted };
                            ui.label(RichText::new(format_rate(m.tx_rate, unit)).monospace().color(col).size(11.5));
                        });
                        row.col(|ui| {
                            let tot = format!(
                                "{} / {}",
                                format_bytes(m.rx_bytes_total),
                                format_bytes(m.tx_bytes_total)
                            );
                            ui.label(RichText::new(tot).monospace().color(p.text_secondary).size(11.0));
                        });
                        row.col(|ui| {
                            let errs = m.errin + m.errout;
                            let drops = m.dropin + m.dropout;
                            let col = if errs > 0 {
                                p.danger
                            } else if drops > 0 {
                                p.warning
                            } else {
                                p.text_muted
                            };
                            ui.label(
                                RichText::new(format!("{errs} / {drops}"))
                                    .monospace()
                                    .color(col)
                                    .size(11.0),
                            );
                        });
                    });
                });
            });
        });
    }
}
