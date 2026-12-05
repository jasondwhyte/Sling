use crate::filter::HostFilter;
use crate::model::{service_name, EngineSnapshot, HostAnnotation, HostStatus, HostTelemetry};
use crate::ui::theme::{
    format_rtt, mono, paint_device_glyph, paint_elided, sans, with_alpha, Palette,
};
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
                    // One column layout for the header and every row, so they always line up;
                    // columns that do not fit are dropped from the right, spare width is shared
                    // out to the text columns.
                    let cols = layout_columns(ui.available_width());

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
                    let st_rect = Rect::from_min_size(hdr_rect.min, Vec2::new(LEAD_W, hdr_h));
                    header_cell(ui, st_rect, "ST", Some(SortColumn::Status), state, p);
                    for c in &cols {
                        let cell = Rect::from_min_size(
                            egui::Pos2::new(hdr_rect.left() + c.x, hdr_rect.top()),
                            Vec2::new(c.w, hdr_h),
                        );
                        header_cell(ui, cell, c.spec.title, c.spec.sort, state, p);
                    }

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
                                let painter = ui.painter_at(rrect);

                                // Device glyph
                                let g_rect = Rect::from_center_size(
                                    egui::Pos2::new(rrect.left() + LEAD_W * 0.5, rrect.center().y),
                                    Vec2::splat(14.0),
                                );
                                paint_device_glyph(&painter, g_rect, host.device_kind, col);

                                for c in &cols {
                                    paint_cell(&painter, rrect, c, host, ann, col, p);
                                }

                                if resp.clicked() {
                                    *selected_host = Some(host.ip);
                                }
                            }
                        });
                });
        });
}

/// Width of the leading status-glyph column.
const LEAD_W: f32 = 42.0;
/// Left padding of text inside a cell.
const CELL_PAD: f32 = 8.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Column {
    Ip,
    Name,
    Group,
    Rtt,
    Wave,
    Jitter,
    Loss,
    Vendor,
    Services,
}

#[derive(Debug, Clone, Copy)]
struct ColumnSpec {
    col: Column,
    title: &'static str,
    sort: Option<SortColumn>,
    /// Narrowest useful width; the column is hidden when it cannot get this much.
    min: f32,
    /// Share of the spare width this column takes (0 = fixed width).
    flex: f32,
    /// Widest the column grows.
    max: f32,
}

/// Table columns, left to right; columns are dropped from the right when space runs out.
const COLUMNS: [ColumnSpec; 9] = [
    ColumnSpec {
        col: Column::Ip,
        title: "IP ADDRESS",
        sort: Some(SortColumn::Ip),
        min: 120.0,
        flex: 0.5,
        max: 260.0,
    },
    ColumnSpec {
        col: Column::Name,
        title: "HOST / ALIAS",
        sort: Some(SortColumn::Name),
        min: 140.0,
        flex: 3.0,
        max: 360.0,
    },
    ColumnSpec {
        col: Column::Group,
        title: "GROUP",
        sort: Some(SortColumn::Group),
        min: 100.0,
        flex: 1.5,
        max: 240.0,
    },
    ColumnSpec {
        col: Column::Rtt,
        title: "RTT",
        sort: Some(SortColumn::Rtt),
        min: 76.0,
        flex: 0.0,
        max: 76.0,
    },
    ColumnSpec {
        col: Column::Wave,
        title: "WAVE",
        sort: None,
        min: 68.0,
        flex: 0.6,
        max: 140.0,
    },
    ColumnSpec {
        col: Column::Jitter,
        title: "JIT",
        sort: Some(SortColumn::Jitter),
        min: 66.0,
        flex: 0.0,
        max: 66.0,
    },
    ColumnSpec {
        col: Column::Loss,
        title: "LOSS",
        sort: Some(SortColumn::Loss),
        min: 60.0,
        flex: 0.0,
        max: 60.0,
    },
    ColumnSpec {
        col: Column::Vendor,
        title: "VENDOR",
        sort: None,
        min: 120.0,
        flex: 1.2,
        max: 220.0,
    },
    ColumnSpec {
        col: Column::Services,
        title: "SERVICES",
        sort: None,
        min: 100.0,
        flex: 3.0,
        max: f32::INFINITY,
    },
];

/// A visible column: its spec, left edge relative to the table's left edge, and width.
#[derive(Debug, Clone, Copy)]
struct PlacedColumn {
    spec: ColumnSpec,
    x: f32,
    w: f32,
}

/// Lays the columns out across a table `width` px wide: as many leading columns as fit at
/// their minimum width, then spare width shared by `flex` (capped at `max`).
fn layout_columns(width: f32) -> Vec<PlacedColumn> {
    let mut used = LEAD_W;
    let mut visible = Vec::new();
    for spec in COLUMNS {
        if used + spec.min > width {
            break;
        }
        used += spec.min;
        visible.push(spec);
    }
    let mut widths: Vec<f32> = visible.iter().map(|s| s.min).collect();
    // Share the spare width; a column that hits its max hands the rest to the others.
    let mut spare = (width - used).max(0.0);
    for _ in 0..visible.len() {
        let flex_total: f32 = visible
            .iter()
            .zip(&widths)
            .filter(|(s, w)| s.flex > 0.0 && **w < s.max)
            .map(|(s, _)| s.flex)
            .sum();
        if spare < 0.5 || flex_total <= 0.0 {
            break;
        }
        let mut given = 0.0;
        for (s, w) in visible.iter().zip(widths.iter_mut()) {
            if s.flex > 0.0 && *w < s.max {
                let add = (spare * s.flex / flex_total).min(s.max - *w);
                *w += add;
                given += add;
            }
        }
        spare -= given;
    }
    let mut x = LEAD_W;
    visible
        .into_iter()
        .zip(widths)
        .map(|(spec, w)| {
            let placed = PlacedColumn { spec, x, w };
            x += w;
            placed
        })
        .collect()
}

fn header_cell(
    ui: &mut egui::Ui,
    rect: Rect,
    title: &str,
    sort: Option<SortColumn>,
    state: &mut TableViewState,
    p: &Palette,
) {
    let active = sort.is_some_and(|c| c == state.sort_col);
    let mut hovered = false;
    if let Some(col) = sort {
        let resp = ui.interact(rect, ui.id().with(("table_hdr", title)), Sense::click());
        hovered = resp.hovered();
        if resp.clicked() {
            if state.sort_col == col {
                state.sort_asc = !state.sort_asc;
            } else {
                state.sort_col = col;
                state.sort_asc = true;
            }
        }
    }
    let text = if active {
        format!("{} {}", title, if state.sort_asc { "▲" } else { "▼" })
    } else {
        title.to_string()
    };
    let color = if active {
        p.accent
    } else if hovered {
        p.text_secondary
    } else {
        p.text_muted
    };
    let (x, align) = if title == "ST" {
        (rect.center().x, egui::Align2::CENTER_CENTER)
    } else {
        (rect.left() + CELL_PAD, egui::Align2::LEFT_CENTER)
    };
    paint_elided(
        ui.painter(),
        egui::Pos2::new(x, rect.center().y),
        align,
        text,
        mono(9.5),
        color,
        rect.width() - CELL_PAD,
    );
}

fn paint_cell(
    painter: &egui::Painter,
    row: Rect,
    c: &PlacedColumn,
    host: &HostTelemetry,
    ann: Option<&HostAnnotation>,
    rtt_col: egui::Color32,
    p: &Palette,
) {
    let x = row.left() + c.x + CELL_PAD;
    let max_w = (c.w - CELL_PAD * 2.0).max(1.0);
    let pos = egui::Pos2::new(x, row.center().y);
    let left = egui::Align2::LEFT_CENTER;
    match c.spec.col {
        Column::Ip => {
            paint_elided(
                painter,
                pos,
                left,
                host.ip.to_string(),
                mono(11.5),
                p.text_primary,
                max_w,
            );
        }
        Column::Name => {
            let nm = host.display_name(ann);
            let (text, color) = if nm.is_empty() {
                ("—", p.text_muted)
            } else {
                (nm, p.text_primary)
            };
            paint_elided(painter, pos, left, text, sans(11.5), color, max_w);
        }
        Column::Group => {
            paint_elided(
                painter,
                pos,
                left,
                host.group_name.as_str(),
                sans(11.0),
                p.group_color(host.group_accent),
                max_w,
            );
        }
        Column::Rtt => {
            paint_elided(
                painter,
                pos,
                left,
                format_rtt(host.last_rtt_ms),
                mono(11.5),
                rtt_col,
                max_w,
            );
        }
        Column::Wave => {
            let sp_rect = Rect::from_min_size(
                egui::Pos2::new(x, row.top() + 7.0),
                Vec2::new(max_w, row.height() - 14.0),
            );
            paint_mini_sparkline(painter, sp_rect, host, rtt_col, p);
        }
        Column::Jitter => {
            let text = if host.ever_seen {
                format!("{:.1}ms", host.jitter_ms)
            } else {
                "--".into()
            };
            paint_elided(
                painter,
                pos,
                left,
                text,
                mono(10.5),
                p.text_secondary,
                max_w,
            );
        }
        Column::Loss => {
            let loss = host.recent_loss_pct();
            let text = if host.sent_count > 0 {
                format!("{:.0}%", loss)
            } else {
                "--".into()
            };
            paint_elided(
                painter,
                pos,
                left,
                text,
                mono(10.5),
                if loss > 0.0 { p.crimson } else { p.text_muted },
                max_w,
            );
        }
        Column::Vendor => {
            let (text, color) = match host.vendor.as_deref() {
                Some(v) => (v, p.text_secondary),
                None => ("—", p.text_muted),
            };
            paint_elided(painter, pos, left, text, sans(10.5), color, max_w);
        }
        Column::Services => {
            if !host.open_ports.is_empty() {
                let svcs: Vec<String> = host
                    .open_ports
                    .iter()
                    .map(|&pt| format!("{}:{}", pt, service_name(pt)))
                    .collect();
                paint_elided(
                    painter,
                    pos,
                    left,
                    svcs.join("  "),
                    mono(9.5),
                    p.cyan,
                    max_w,
                );
            }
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
        SortColumn::Name => SortKey::Text(Cow::Owned(
            h.display_name(annotations.get(&h.ip)).to_ascii_lowercase(),
        )),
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{GroupAccent, ProbeMethod, TargetEntry};
    use std::time::Instant;

    fn titles(width: f32) -> Vec<&'static str> {
        layout_columns(width).iter().map(|c| c.spec.title).collect()
    }

    #[test]
    fn columns_drop_from_the_right_and_never_overflow() {
        assert!(titles(0.0).is_empty());
        assert_eq!(titles(LEAD_W + 120.0), vec!["IP ADDRESS"]);
        let all = titles(1600.0);
        assert_eq!(all.len(), COLUMNS.len());
        assert_eq!(all.last(), Some(&"SERVICES"));
        for w in [300.0, 520.0, 812.0, 896.0, 1212.0, 1890.0, 3000.0] {
            let cols = layout_columns(w);
            let right = cols.last().map(|c| c.x + c.w).unwrap_or(LEAD_W);
            assert!(right <= w + 0.01, "width {}: columns end at {}", w, right);
            // Contiguous, in order, each at least its minimum.
            let mut x = LEAD_W;
            for c in &cols {
                assert!((c.x - x).abs() < 0.01);
                assert!(c.w + 0.01 >= c.spec.min && c.w <= c.spec.max + 0.01);
                x += c.w;
            }
        }
    }

    #[test]
    fn spare_width_goes_to_text_columns() {
        let cols = layout_columns(1890.0);
        let w = |t: &str| cols.iter().find(|c| c.spec.title == t).unwrap().w;
        assert!(w("HOST / ALIAS") > 140.0);
        assert!(w("GROUP") > 100.0);
        assert_eq!(w("RTT"), 76.0, "fixed columns keep their width");
        // With every column showing, the table is filled to the edge (services is unbounded).
        let last = cols.last().unwrap();
        assert!((last.x + last.w - 1890.0).abs() < 0.5);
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
