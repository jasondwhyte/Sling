use crate::filter::HostFilter;
use crate::model::{service_name, EngineSnapshot, HostAnnotation, HostStatus, HostTelemetry};
use crate::ui::theme::{format_rtt, mono, paint_device_glyph, sans, with_alpha, Palette};
use crate::ui::wafer::paint_mini_sparkline;
use eframe::egui::{self, CornerRadius, Rect, Sense, Stroke, Vec2};
use std::borrow::Cow;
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
    annotations: &HashMap<IpAddr, HostAnnotation>,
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
            let ann = annotations.get(&h.ip);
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

    sort_rows(&mut rows, annotations, state.sort_col, state.sort_asc);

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
                    // Columns that fit the table width; the rest are left out of both the header
                    // and the rows, so the header never pushes the table past its container.
                    let n_cols = visible_columns(ui.available_width());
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
                            if n_cols > 0 {
                                header_btn(ui, "IP ADDRESS", 122.0, SortColumn::Ip, state, p);
                            }
                            if n_cols > 1 {
                                header_btn(ui, "HOST / ALIAS", 155.0, SortColumn::Name, state, p);
                            }
                            if n_cols > 2 {
                                header_btn(ui, "GROUP", 104.0, SortColumn::Group, state, p);
                            }
                            if n_cols > 3 {
                                header_btn(ui, "RTT", 68.0, SortColumn::Rtt, state, p);
                            }
                            if n_cols > 4 {
                                ui.add_sized([60.0, 20.0], egui::Label::new(egui::RichText::new("WAVE").font(mono(9.5)).color(p.text_muted)));
                            }
                            if n_cols > 5 {
                                header_btn(ui, "JIT", 56.0, SortColumn::Jitter, state, p);
                            }
                            if n_cols > 6 {
                                header_btn(ui, "LOSS", 54.0, SortColumn::Loss, state, p);
                            }
                            if n_cols > 7 {
                                ui.add_sized([120.0, 20.0], egui::Label::new(egui::RichText::new("VENDOR").font(mono(9.5)).color(p.text_muted)));
                            }
                            if n_cols > 8 {
                                ui.label(egui::RichText::new("SERVICES").font(mono(9.5)).color(p.text_muted));
                            }
                        });
                    });

                    // Virtualized rows via show_rows for ultra-fast 60fps scrolling even with 1000+ hosts
                    let row_h = 30.0;
                    egui::ScrollArea::vertical()
                        .auto_shrink([false, false])
                        .show_rows(ui, row_h, rows.len(), |ui, row_range| {
                            for idx in row_range {
                                let host = rows[idx];
                                let ann = annotations.get(&host.ip);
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
                                // Clip cell text to the visible columns (see `n_cols`).
                                let painter = ui.painter_at(rrect.with_max_x(columns_right(rrect, n_cols)));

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

/// Right edge, relative to the row's left edge, of each data column after the status glyph:
/// IP, host / alias, group, RTT, wave, jitter, loss, vendor, services (minimum useful width).
const COLUMN_ENDS: [f32; 9] = [172.0, 335.0, 447.0, 521.0, 589.0, 653.0, 715.0, 843.0, 903.0];

/// Number of leading data columns that fit completely in a table `width` px wide.
fn visible_columns(width: f32) -> usize {
    COLUMN_ENDS.iter().take_while(|&&end| end <= width).count()
}

/// Right clip edge for a row's cell text when `n_cols` columns are visible: the end of the
/// last visible fixed column, or the row's own right edge once the free-width services
/// column is shown.
fn columns_right(row: Rect, n_cols: usize) -> f32 {
    if n_cols >= COLUMN_ENDS.len() {
        row.right()
    } else if n_cols == 0 {
        row.left() + 42.0
    } else {
        (row.left() + COLUMN_ENDS[n_cols - 1]).min(row.right())
    }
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

/// Per-row sort key, computed once per frame (not once per comparison).
#[derive(Debug, Clone, PartialEq)]
enum SortKey<'a> {
    /// Sort by the IP tiebreak alone.
    Ip,
    Rank(u8),
    Text(Cow<'a, str>),
    Num(f32),
}

fn sort_key<'a>(
    col: SortColumn,
    h: &'a HostTelemetry,
    annotations: &'a HashMap<IpAddr, HostAnnotation>,
) -> SortKey<'a> {
    match col {
        SortColumn::Status => SortKey::Rank(status_rank(h.status)),
        SortColumn::Ip => SortKey::Ip,
        SortColumn::Name => {
            SortKey::Text(Cow::Owned(h.display_name(annotations.get(&h.ip)).to_ascii_lowercase()))
        }
        SortColumn::Group => SortKey::Text(Cow::Borrowed(h.group_name.as_str())),
        SortColumn::Rtt => SortKey::Num(h.last_rtt_ms.unwrap_or(f32::INFINITY)),
        SortColumn::Jitter => SortKey::Num(h.jitter_ms),
        SortColumn::Loss => SortKey::Num(h.recent_loss_pct()),
    }
}

/// Primary key, then IP as the tiebreak; descending reverses the whole ordering.
fn compare_keyed(a: (&SortKey, IpAddr), b: (&SortKey, IpAddr), asc: bool) -> Ordering {
    let primary = match (a.0, b.0) {
        (SortKey::Rank(x), SortKey::Rank(y)) => x.cmp(y),
        (SortKey::Text(x), SortKey::Text(y)) => x.cmp(y),
        (SortKey::Num(x), SortKey::Num(y)) => x.partial_cmp(y).unwrap_or(Ordering::Equal),
        _ => Ordering::Equal,
    };
    let ord = primary.then_with(|| a.1.cmp(&b.1));
    if asc { ord } else { ord.reverse() }
}

/// Sort table rows by `col`, computing each row's key once.
fn sort_rows(
    rows: &mut Vec<&HostTelemetry>,
    annotations: &HashMap<IpAddr, HostAnnotation>,
    col: SortColumn,
    asc: bool,
) {
    let mut keyed: Vec<(SortKey, &HostTelemetry)> =
        rows.iter().map(|h| (sort_key(col, h, annotations), *h)).collect();
    keyed.sort_by(|a, b| compare_keyed((&a.0, a.1.ip), (&b.0, b.1.ip), asc));
    rows.clear();
    rows.extend(keyed.into_iter().map(|(_, h)| h));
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{GroupAccent, ProbeMethod, TargetEntry};
    use std::time::Instant;

    #[test]
    fn visible_columns_drop_from_the_right() {
        assert_eq!(visible_columns(0.0), 0);
        assert_eq!(visible_columns(812.0), 7); // 840 px window: through LOSS
        assert_eq!(visible_columns(896.0), 8); // 1240 px with inspector: through VENDOR
        assert_eq!(visible_columns(1212.0), 9);
        assert!(COLUMN_ENDS.windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    fn row_clip_stays_inside_row() {
        let row = Rect::from_min_max(egui::Pos2::new(14.0, 0.0), egui::Pos2::new(826.0, 30.0));
        let n = visible_columns(row.width());
        assert_eq!(columns_right(row, n), 14.0 + 715.0);
        assert_eq!(columns_right(row, COLUMN_ENDS.len()), row.right());
        assert!(columns_right(row, 0) <= row.right());
    }

    fn host(last: u8, group: &str, label: Option<&str>) -> HostTelemetry {
        HostTelemetry::from_entry(&TargetEntry {
            ip: IpAddr::from([10, 0, 0, last]),
            group_name: group.into(),
            group_index: 0,
            group_accent: GroupAccent::Cyan,
            is_explicit_endpoint: true,
            input_label: label.map(str::to_string),
            sector_slot: 0.5,
        })
    }

    fn order(hosts: &[HostTelemetry], ann: &HashMap<IpAddr, HostAnnotation>, col: SortColumn, asc: bool) -> Vec<u8> {
        let mut rows: Vec<&HostTelemetry> = hosts.iter().collect();
        sort_rows(&mut rows, ann, col, asc);
        rows.iter()
            .map(|h| match h.ip {
                IpAddr::V4(v4) => v4.octets()[3],
                IpAddr::V6(_) => 0,
            })
            .collect()
    }

    #[test]
    fn jitter_and_loss_ties_break_by_ip_in_both_directions() {
        // Inserted out of IP order; all have equal jitter and loss.
        let hosts = vec![host(3, "g", None), host(1, "g", None), host(2, "g", None)];
        let ann = HashMap::new();
        for col in [SortColumn::Jitter, SortColumn::Loss] {
            assert_eq!(order(&hosts, &ann, col, true), vec![1, 2, 3], "{:?}", col);
            assert_eq!(order(&hosts, &ann, col, false), vec![3, 2, 1], "{:?}", col);
        }
    }

    #[test]
    fn numeric_columns_sort_by_value_then_ip() {
        let now = Instant::now();
        let mut a = host(1, "g", None);
        let mut b = host(2, "g", None);
        let c = host(3, "g", None); // never probed: no RTT, sorts last ascending
        a.record_probe(Some(20.0), ProbeMethod::Icmp, now);
        b.record_probe(Some(5.0), ProbeMethod::Icmp, now);
        a.jitter_ms = 1.0;
        b.jitter_ms = 4.0;
        let mut lossy = host(4, "g", None);
        lossy.record_probe(None, ProbeMethod::None, now);
        let hosts = vec![a, b, c, lossy];
        let ann = HashMap::new();
        assert_eq!(order(&hosts, &ann, SortColumn::Rtt, true), vec![2, 1, 3, 4]);
        assert_eq!(order(&hosts, &ann, SortColumn::Jitter, false), vec![2, 1, 4, 3]);
        assert_eq!(order(&hosts, &ann, SortColumn::Loss, false), vec![4, 3, 2, 1]);
    }

    #[test]
    fn name_sort_is_case_insensitive_and_uses_aliases() {
        let hosts = vec![
            host(1, "g", Some("zeta")),
            host(2, "g", Some("Alpha")),
            host(3, "g", Some("beta")),
            host(4, "g", Some("BETA")),
        ];
        let mut ann = HashMap::new();
        ann.insert(
            IpAddr::from([10, 0, 0, 1]),
            HostAnnotation {
                alias: Some("aardvark".into()),
                pinned: false,
            },
        );
        assert_eq!(order(&hosts, &ann, SortColumn::Name, true), vec![1, 2, 3, 4]);
        assert_eq!(order(&hosts, &ann, SortColumn::Name, false), vec![4, 3, 2, 1]);
    }

    #[test]
    fn group_ip_and_status_sort_then_ip() {
        let hosts = vec![host(2, "b", None), host(3, "a", None), host(1, "b", None)];
        let ann = HashMap::new();
        assert_eq!(order(&hosts, &ann, SortColumn::Group, true), vec![3, 1, 2]);
        assert_eq!(order(&hosts, &ann, SortColumn::Ip, true), vec![1, 2, 3]);
        assert_eq!(order(&hosts, &ann, SortColumn::Status, true), vec![1, 2, 3]);
    }
}
