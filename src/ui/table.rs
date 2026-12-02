use crate::filter::HostFilter;
use crate::model::{service_name, EngineSnapshot, HostAnnotation, HostStatus, HostTelemetry};
use crate::ui::theme::{format_rtt, mono, paint_device_glyph, sans, with_alpha, Palette};
use crate::ui::wafer::paint_mini_sparkline;
use eframe::egui::{self, CornerRadius, Rect, Sense, Stroke, Vec2};
use std::cmp::Ordering;
use std::collections::HashMap;
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortColumn {
    Status,
    Ip,
    Name,
    Group,
    Rtt,
    Jitter,
    Loss,
}

pub struct TableViewState {
    pub sort_col: SortColumn,
    pub sort_asc: bool,
    pub active_only: bool,
}

impl Default for TableViewState {
    fn default() -> Self {
        Self {
            sort_col: SortColumn::Rtt,
            sort_asc: true,
            active_only: true,
        }
    }
}

pub fn render_table_lens(
    ui: &mut egui::Ui,
    snap: &EngineSnapshot,
    annotations: &HashMap<String, HostAnnotation>,
    filter: &HostFilter,
    selected_host: &mut Option<IpAddr>,
    state: &mut TableViewState,
    p: &Palette,
) {
    let mut rows: Vec<&HostTelemetry> = snap
        .host_order
        .iter()
        .filter_map(|ip| snap.hosts.get(ip))
        .filter(|h| {
            let ann = annotations.get(&h.ip.to_string());
            if !filter.matches(h, ann) {
                return false;
            }
            if state.active_only && filter.is_empty() {
                h.ever_seen || h.is_explicit_endpoint
            } else {
                true
            }
        })
        .collect();

    rows.sort_by(|a, b| {
        let ord = match state.sort_col {
            SortColumn::Status => status_rank(a.status).cmp(&status_rank(b.status)).then_with(|| a.ip.cmp(&b.ip)),
            SortColumn::Ip => a.ip.cmp(&b.ip),
            SortColumn::Name => {
                let na = a.display_name(annotations.get(&a.ip.to_string())).to_ascii_lowercase();
                let nb = b.display_name(annotations.get(&b.ip.to_string())).to_ascii_lowercase();
                na.cmp(&nb).then_with(|| a.ip.cmp(&b.ip))
            }
            SortColumn::Group => a.group_name.cmp(&b.group_name).then_with(|| a.ip.cmp(&b.ip)),
            SortColumn::Rtt => {
                let ra = a.last_rtt_ms.unwrap_or(f32::INFINITY);
                let rb = b.last_rtt_ms.unwrap_or(f32::INFINITY);
                ra.partial_cmp(&rb).unwrap_or(Ordering::Equal).then_with(|| a.ip.cmp(&b.ip))
            }
            SortColumn::Jitter => a
                .jitter_ms
                .partial_cmp(&b.jitter_ms)
                .unwrap_or(Ordering::Equal),
            SortColumn::Loss => a
                .recent_loss_pct()
                .partial_cmp(&b.recent_loss_pct())
                .unwrap_or(Ordering::Equal),
        };
        if state.sort_asc { ord } else { ord.reverse() }
    });

    egui::Frame::new()
        .fill(p.bg_canvas)
        .inner_margin(egui::Margin::symmetric(14, 10))
        .show(ui, |ui| {
            // Sub-toolbar
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new(format!("{} HOSTS", rows.len()))
                        .font(mono(10.5))
                        .color(p.text_muted),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let lbl = if state.active_only {
                        "Showing: Active & Endpoints"
                    } else {
                        "Showing: All CIDR Targets"
                    };
                    if ui
                        .add(
                            egui::Button::new(egui::RichText::new(lbl).font(sans(10.5)).color(p.text_secondary))
                                .fill(p.bg_elevated)
                                .stroke(Stroke::new(1.0_f32, p.border))
                                .corner_radius(CornerRadius::same(6)),
                        )
                        .clicked()
                    {
                        state.active_only = !state.active_only;
                    }
                });
            });

            ui.add_space(6.0);

            egui::Frame::new()
                .fill(p.bg_panel)
                .stroke(Stroke::new(1.0_f32, p.border))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(egui::Margin::same(0))
                .show(ui, |ui| {
                    // Column header row
                    let hdr_h = 30.0;
                    let (hdr_rect, _) =
                        ui.allocate_exact_size(Vec2::new(ui.available_width(), hdr_h), Sense::hover());
                    ui.painter().rect_filled(
                        hdr_rect,
                        CornerRadius { nw: 10, ne: 10, sw: 0, se: 0 },
                        p.bg_elevated,
                    );
                    ui.painter().line_segment(
                        [hdr_rect.left_bottom(), hdr_rect.right_bottom()],
                        Stroke::new(1.0_f32, p.border),
                    );

                    ui.scope_builder(egui::UiBuilder::new().max_rect(hdr_rect), |ui| {
                        ui.horizontal_centered(|ui| {
                            ui.add_space(10.0);
                            header_btn(ui, "ST", 26.0, SortColumn::Status, state, p);
                            header_btn(ui, "IP ADDRESS", 122.0, SortColumn::Ip, state, p);
                            header_btn(ui, "HOST / ALIAS", 155.0, SortColumn::Name, state, p);
                            header_btn(ui, "GROUP", 104.0, SortColumn::Group, state, p);
                            header_btn(ui, "RTT", 68.0, SortColumn::Rtt, state, p);
                            ui.add_sized([60.0, 20.0], egui::Label::new(egui::RichText::new("WAVE").font(mono(9.5)).color(p.text_muted)));
                            header_btn(ui, "JIT", 56.0, SortColumn::Jitter, state, p);
                            header_btn(ui, "LOSS", 54.0, SortColumn::Loss, state, p);
                            ui.add_sized([120.0, 20.0], egui::Label::new(egui::RichText::new("VENDOR").font(mono(9.5)).color(p.text_muted)));
                            ui.label(egui::RichText::new("SERVICES").font(mono(9.5)).color(p.text_muted));
                        });
                    });

                    // Virtualized rows via show_rows for ultra-fast 60fps scrolling even with 1000+ hosts
                    let row_h = 30.0;
                    egui::ScrollArea::vertical()
                        .auto_shrink([false, false])
                        .show_rows(ui, row_h, rows.len(), |ui, row_range| {
                            for idx in row_range {
                                let host = rows[idx];
                                let ann = annotations.get(&host.ip.to_string());
                                let is_selected = *selected_host == Some(host.ip);
                                let (rrect, resp) = ui.allocate_exact_size(
                                    Vec2::new(ui.available_width(), row_h),
                                    Sense::click(),
                                );

                                let bg = if is_selected {
                                    with_alpha(p.accent, if p.dark { 36 } else { 28 })
                                } else if resp.hovered() {
                                    p.bg_hover
                                } else if idx % 2 == 1 {
                                    with_alpha(p.bg_elevated, if p.dark { 95 } else { 110 })
                                } else {
                                    p.bg_panel
                                };
                                ui.painter().rect_filled(rrect, CornerRadius::ZERO, bg);
                                ui.painter().line_segment(
                                    [rrect.left_bottom(), rrect.right_bottom()],
                                    Stroke::new(0.5_f32, with_alpha(p.border, 120)),
                                );

                                let col = p.rtt_color(host.last_rtt_ms, host.status);
                                let painter = ui.painter_at(rrect);

                                // Device glyph
                                let g_rect = Rect::from_center_size(
                                    egui::Pos2::new(rrect.left() + 21.0, rrect.center().y),
                                    Vec2::splat(14.0),
                                );
                                paint_device_glyph(&painter, g_rect, host.device_kind, col);

                                let mut x = rrect.left() + 42.0;
                                let cy = rrect.center().y;

                                // IP
                                painter.text(
                                    egui::Pos2::new(x, cy),
                                    egui::Align2::LEFT_CENTER,
                                    host.ip.to_string(),
                                    mono(11.5),
                                    p.text_primary,
                                );
                                x += 130.0;

                                // Name / Alias
                                let nm = host.display_name(ann);
                                let nm_disp = if nm.is_empty() { "—" } else { nm };
                                painter.text(
                                    egui::Pos2::new(x, cy),
                                    egui::Align2::LEFT_CENTER,
                                    truncate(nm_disp, 20),
                                    sans(11.5),
                                    if nm.is_empty() { p.text_muted } else { p.text_primary },
                                );
                                x += 163.0;

                                // Group
                                painter.text(
                                    egui::Pos2::new(x, cy),
                                    egui::Align2::LEFT_CENTER,
                                    truncate(&host.group_name, 13),
                                    sans(11.0),
                                    p.group_color(host.group_accent),
                                );
                                x += 112.0;

                                // RTT
                                painter.text(
                                    egui::Pos2::new(x, cy),
                                    egui::Align2::LEFT_CENTER,
                                    format_rtt(host.last_rtt_ms),
                                    mono(11.5),
                                    col,
                                );
                                x += 74.0;

                                // Inline mini sparkline
                                let sp_rect = Rect::from_min_size(
                                    egui::Pos2::new(x, rrect.top() + 7.0),
                                    Vec2::new(54.0, row_h - 14.0),
                                );
                                paint_mini_sparkline(&painter, sp_rect, host, col, p);
                                x += 68.0;

                                // Jitter
                                painter.text(
                                    egui::Pos2::new(x, cy),
                                    egui::Align2::LEFT_CENTER,
                                    if host.ever_seen {
                                        format!("{:.1}ms", host.jitter_ms)
                                    } else {
                                        "--".into()
                                    },
                                    mono(10.5),
                                    p.text_secondary,
                                );
                                x += 64.0;

                                // Loss
                                let loss = host.recent_loss_pct();
                                painter.text(
                                    egui::Pos2::new(x, cy),
                                    egui::Align2::LEFT_CENTER,
                                    if host.sent_count > 0 {
                                        format!("{:.0}%", loss)
                                    } else {
                                        "--".into()
                                    },
                                    mono(10.5),
                                    if loss > 0.0 { p.crimson } else { p.text_muted },
                                );
                                x += 62.0;

                                // Vendor
                                let vend = host.vendor.as_deref().unwrap_or("—");
                                painter.text(
                                    egui::Pos2::new(x, cy),
                                    egui::Align2::LEFT_CENTER,
                                    truncate(vend, 16),
                                    sans(10.5),
                                    if host.vendor.is_some() { p.text_secondary } else { p.text_muted },
                                );
                                x += 128.0;

                                // Services
                                if !host.open_ports.is_empty() && x < rrect.right() - 20.0 {
                                    let svcs: Vec<String> = host
                                        .open_ports
                                        .iter()
                                        .take(5)
                                        .map(|&pt| format!("{}:{}", pt, service_name(pt)))
                                        .collect();
                                    painter.text(
                                        egui::Pos2::new(x, cy),
                                        egui::Align2::LEFT_CENTER,
                                        svcs.join("  "),
                                        mono(9.5),
                                        p.cyan,
                                    );
                                }

                                if resp.clicked() {
                                    *selected_host = Some(host.ip);
                                }
                            }
                        });
                });
        });
}

fn header_btn(
    ui: &mut egui::Ui,
    label: &str,
    width: f32,
    col: SortColumn,
    state: &mut TableViewState,
    p: &Palette,
) {
    let active = state.sort_col == col;
    let text = if active {
        format!("{} {}", label, if state.sort_asc { "▲" } else { "▼" })
    } else {
        label.to_string()
    };
    let resp = ui.add_sized(
        [width, 20.0],
        egui::Button::new(
            egui::RichText::new(text)
                .font(mono(9.5))
                .color(if active { p.accent } else { p.text_muted }),
        )
        .frame(false),
    );
    if resp.clicked() {
        if state.sort_col == col {
            state.sort_asc = !state.sort_asc;
        } else {
            state.sort_col = col;
            state.sort_asc = true;
        }
    }
}

fn status_rank(s: HostStatus) -> u8 {
    match s {
        HostStatus::Alive => 0,
        HostStatus::Degraded => 1,
        HostStatus::Down => 2,
        HostStatus::Unknown => 3,
    }
}

fn truncate(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max_chars.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}
