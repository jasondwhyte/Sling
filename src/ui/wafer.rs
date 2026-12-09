use crate::filter::HostFilter;
use crate::model::{EndpointCardGroup, EngineSnapshot, HostAnnotation, HostStatus, WaferBlock};
use crate::ui::theme::{
    format_rtt, lerp_color, mono, paint_device_glyph, paint_elided, sans, with_alpha, Palette,
};
use eframe::egui::{self, Align2, Color32, CornerRadius, Pos2, Rect, Sense, Stroke, Vec2};
use std::collections::HashMap;
use std::net::IpAddr;

pub fn render_wafer_deck(
    ui: &mut egui::Ui,
    snap: &EngineSnapshot,
    annotations: &HashMap<IpAddr, HostAnnotation>,
    filter: &HostFilter,
    selected_host: &mut Option<IpAddr>,
    p: &Palette,
) {
    let filter_active = !filter.is_empty();

    egui::Frame::new()
        .fill(p.bg_canvas)
        // The right margin is split with a gutter inside the scroll area, so the floating
        // scroll bar sits beside the cards instead of over their right border.
        .inner_margin(egui::Margin {
            left: 14,
            right: 14 - DECK_SCROLL_GUTTER as i8,
            top: 12,
            bottom: 12,
        })
        .show(ui, |ui| {
            let view_h = ui.available_height();
            egui::ScrollArea::vertical()
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.set_max_width((ui.available_width() - DECK_SCROLL_GUTTER).max(0.0));
                    // Section 1: Explicit Endpoint Beacons (e.g., Global Edge / WAN targets)
                    for eg in &snap.endpoint_groups {
                        render_endpoint_group_card(ui, eg, snap, annotations, filter, filter_active, selected_host, p);
                        ui.add_space(12.0);
                    }

                    // Section 2: 16x16 /24 Subnet Silicon Wafers
                    if !snap.wafers.is_empty() {
                        let (cols, card_w) =
                            wafer_deck_columns(ui.available_width(), snap.wafers.len());
                        let used_h = ui.cursor().top() - ui.min_rect().top();
                        // What a card adds around its grid is measured from the previous frame,
                        // so one row of wafers ends exactly at the bottom of the view.
                        let chrome_id = egui::Id::new("sling_wafer_card_chrome_h");
                        let chrome_h = ui
                            .data(|d| d.get_temp::<f32>(chrome_id))
                            .unwrap_or(WAFER_CARD_CHROME_H);
                        let grid_max_h = wafer_grid_max_height(
                            view_h,
                            used_h,
                            chrome_h,
                            snap.wafers.len() <= cols,
                        );
                        let grid_h =
                            wafer_grid_metrics(wafer_card_content_width(card_w), grid_max_h).grid_h;

                        for (row_idx, chunk) in snap.wafers.chunks(cols).enumerate() {
                            let row_top = ui.cursor().top();
                            ui.horizontal_top(|ui| {
                                ui.spacing_mut().item_spacing.x = CARD_GAP;
                                for wafer in chunk {
                                    render_single_wafer_card(
                                        ui,
                                        wafer,
                                        card_w,
                                        grid_max_h,
                                        snap,
                                        annotations,
                                        filter,
                                        filter_active,
                                        selected_host,
                                        p,
                                    );
                                }
                            });
                            ui.add_space(12.0);
                            if row_idx == 0 {
                                let measured = ui.cursor().top() - row_top - grid_h;
                                if (measured - chrome_h).abs() > 0.5 {
                                    ui.data_mut(|d| d.insert_temp(chrome_id, measured));
                                    ui.ctx().request_repaint();
                                }
                            }
                        }
                    }

                    if snap.wafers.is_empty() && snap.endpoint_groups.is_empty() {
                        ui.vertical_centered(|ui| {
                            ui.add_space(60.0);
                            ui.label(
                                egui::RichText::new("No active CIDRs or endpoints in this profile.")
                                    .font(sans(13.0))
                                    .color(p.text_secondary),
                            );
                            ui.add_space(6.0);
                            ui.label(
                                egui::RichText::new("Click Edit Profile in the top bar to add subnets or targets.")
                                    .font(sans(11.5))
                                    .color(p.text_muted),
                            );
                        });
                    }
                });
        });
}

#[allow(clippy::too_many_arguments)]
fn render_endpoint_group_card(
    ui: &mut egui::Ui,
    eg: &EndpointCardGroup,
    snap: &EngineSnapshot,
    annotations: &HashMap<IpAddr, HostAnnotation>,
    filter: &HostFilter,
    filter_active: bool,
    selected_host: &mut Option<IpAddr>,
    p: &Palette,
) {
    let gcol = p.group_color(eg.group_accent);
    let alive = eg
        .ips
        .iter()
        .filter(|ip| {
            snap.hosts
                .get(ip)
                .map(|h| h.status.is_reachable())
                .unwrap_or(false)
        })
        .count();

    egui::Frame::new()
        .fill(p.bg_panel)
        .stroke(Stroke::new(1.0_f32, p.border))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(egui::Margin::same(12))
        .show(ui, |ui| {
            // Card header
            ui.horizontal(|ui| {
                let (dot_r, _) = ui.allocate_exact_size(Vec2::splat(10.0), Sense::hover());
                ui.painter().circle_filled(dot_r.center(), 3.8, gcol);
                ui.label(
                    egui::RichText::new(&eg.group_name)
                        .font(sans(12.5))
                        .strong()
                        .color(p.text_primary),
                );
                ui.label(
                    egui::RichText::new("ENDPOINTS")
                        .font(mono(9.5))
                        .color(p.text_muted),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(
                        egui::RichText::new(format!("{}/{} ONLINE", alive, eg.ips.len()))
                            .font(mono(10.0))
                            .color(if alive == eg.ips.len() { p.emerald } else { p.amber }),
                    );
                });
            });
            ui.add_space(8.0);

            // Responsive beacon tile grid
            let avail_w = ui.available_width();
            let tile_min_w = 158.0;
            let cols = ((avail_w / (tile_min_w + 8.0)).floor() as usize).clamp(1, 6);
            let tile_w = ((avail_w - (cols.saturating_sub(1) as f32) * 8.0) / cols as f32).max(132.0);

            for row in eg.ips.chunks(cols) {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    for &ip in row {
                        let Some(host) = snap.hosts.get(&ip) else {
                            continue;
                        };
                        let ann = annotations.get(&ip);
                        let matches = filter.matches(host, ann);
                        let is_selected = *selected_host == Some(ip);

                        let (tile_rect, resp) = ui.allocate_exact_size(Vec2::new(tile_w, 60.0), Sense::click());
                        let painter = ui.painter_at(tile_rect);

                        let col = p.rtt_color(host.last_rtt_ms, host.status);
                        let bg = if is_selected {
                            p.bg_hover
                        } else if resp.hovered() {
                            lerp_color(p.bg_elevated, p.bg_hover, 0.7)
                        } else {
                            p.bg_elevated
                        };
                        let border_col = if is_selected { p.accent } else { p.border };

                        painter.rect_filled(tile_rect, CornerRadius::same(7), bg);
                        painter.rect_stroke(
                            tile_rect,
                            CornerRadius::same(7),
                            Stroke::new(if is_selected { 1.4_f32 } else { 1.0_f32 }, border_col),
                            egui::StrokeKind::Inside,
                        );

                        let dim_alpha = if filter_active && !matches && !is_selected { 60 } else { 255 };
                        let col_eff = with_alpha(col, dim_alpha);

                        // Top row: Device glyph + Name/IP
                        let icon_rect = Rect::from_min_size(tile_rect.left_top() + Vec2::new(8.0, 8.0), Vec2::splat(14.0));
                        paint_device_glyph(&painter, icon_rect, host.device_kind, col_eff);

                        let name = host.display_name(ann);
                        let title = if !name.is_empty() {
                            name.to_string()
                        } else {
                            ip.to_string()
                        };
                        paint_elided(
                            &painter,
                            Pos2::new(tile_rect.left() + 26.0, tile_rect.top() + 9.0),
                            Align2::LEFT_TOP,
                            title,
                            sans(11.0),
                            with_alpha(p.text_primary, dim_alpha),
                            tile_rect.width() - 34.0,
                        );

                        // Live RTT readout bottom-left
                        painter.text(
                            Pos2::new(tile_rect.left() + 10.0, tile_rect.bottom() - 9.0),
                            Align2::LEFT_BOTTOM,
                            format_rtt(host.last_rtt_ms),
                            mono(13.0),
                            col_eff,
                        );

                        // Inline mini sparkline bottom-right
                        let spark_rect = Rect::from_min_max(
                            Pos2::new(tile_rect.right() - 62.0, tile_rect.top() + 28.0),
                            Pos2::new(tile_rect.right() - 8.0, tile_rect.bottom() - 8.0),
                        );
                        paint_mini_sparkline(&painter, spark_rect, host, col_eff, p);

                        if resp.clicked() {
                            *selected_host = Some(ip);
                        }
                    }
                });
                ui.add_space(6.0);
            }
        });
}

/// Space kept free right of the cards for the floating scroll bar (6 px wide).
const DECK_SCROLL_GUTTER: f32 = 10.0;
const CARD_GAP: f32 = 12.0;
const CARD_MIN_W: f32 = 286.0;
const CARD_MAX_COLS: usize = 3;
/// Horizontal space a wafer card's frame adds around its content: 2 x 12 px inner margin
/// plus 2 x 1 px stroke (egui 0.31 includes the stroke in the frame's size).
const CARD_CHROME_W: f32 = 26.0;
const GRID_AXIS_LEFT: f32 = 18.0;
const GRID_AXIS_TOP: f32 = 14.0;
const GRID_GAP: f32 = 2.2;
/// Smallest height offered to a grid, so a short window scrolls instead of crushing the cells.
const GRID_MIN_H: f32 = 224.0;
/// First-frame guess for the height a wafer card adds around its grid (frame margins and
/// stroke, the two-line header, the column-index strip, the footer line and spacing); the
/// real value is measured while rendering.
const WAFER_CARD_CHROME_H: f32 = 132.0;
const GRID_MIN_CELL: f32 = 4.0;
/// Widest a cell gets relative to its height when a card is much wider than it is tall.
const CELL_MAX_ASPECT: f32 = 4.0;

/// Number of wafer cards per row and the outer width of each card, so that
/// `cols * card_w + (cols - 1) * CARD_GAP <= avail_w` (whole pixels, never negative). Never
/// more columns than there are wafers, so one or two wafers fill the row instead of leaving
/// empty slots beside them.
fn wafer_deck_columns(avail_w: f32, n_wafers: usize) -> (usize, f32) {
    let avail = avail_w.max(0.0);
    let cols = (((avail + CARD_GAP) / (CARD_MIN_W + CARD_GAP)).floor() as usize)
        .clamp(1, CARD_MAX_COLS)
        .min(n_wafers.max(1));
    let card_w = ((avail - (cols - 1) as f32 * CARD_GAP) / cols as f32)
        .floor()
        .max(0.0);
    (cols, card_w)
}

/// Content width inside a wafer card of outer width `card_w`.
fn wafer_card_content_width(card_w: f32) -> f32 {
    (card_w - CARD_CHROME_W).max(0.0)
}

/// Height available to each card's grid (the 16 rows, without the column-index strip). A single
/// row of wafers fills the height left under whatever precedes it (`used_h`); several rows each
/// get up to one full view, so a whole wafer is always visible at once while the deck scrolls.
fn wafer_grid_max_height(view_h: f32, used_h: f32, chrome_h: f32, single_row: bool) -> f32 {
    let avail = if single_row { view_h - used_h } else { view_h };
    (avail - chrome_h).max(GRID_MIN_H)
}

/// Size of a 16x16 wafer grid (without axis labels) that scales with its card.
#[derive(Debug, Clone, Copy, PartialEq)]
struct GridMetrics {
    cell_w: f32,
    cell_h: f32,
    grid_w: f32,
    grid_h: f32,
}

/// Cells grow with the card: as wide as `content_w` allows next to the row-label column, as
/// tall as `max_h` allows, never taller than wide and at most `CELL_MAX_ASPECT` times wider
/// than tall. Whole pixels, so the cell edges stay crisp.
fn wafer_grid_metrics(content_w: f32, max_h: f32) -> GridMetrics {
    let gaps = GRID_GAP * 15.0;
    let fill_w = ((content_w - GRID_AXIS_LEFT - gaps) / 16.0)
        .floor()
        .max(GRID_MIN_CELL);
    let cell_h = ((max_h - gaps) / 16.0).floor().clamp(GRID_MIN_CELL, fill_w);
    let cell_w = fill_w.min((cell_h * CELL_MAX_ASPECT).floor());
    GridMetrics {
        cell_w,
        cell_h,
        grid_w: cell_w * 16.0 + gaps,
        grid_h: cell_h * 16.0 + gaps,
    }
}

#[allow(clippy::too_many_arguments)]
fn render_single_wafer_card(
    ui: &mut egui::Ui,
    wafer: &WaferBlock,
    card_w: f32,
    grid_max_h: f32,
    snap: &EngineSnapshot,
    annotations: &HashMap<IpAddr, HostAnnotation>,
    filter: &HostFilter,
    filter_active: bool,
    selected_host: &mut Option<IpAddr>,
    p: &Palette,
) {
    let gcol = p.group_color(wafer.group_accent);

    // Compute alive count and median RTT for this /24 wafer
    let mut alive_count = 0usize;
    let mut rtts = Vec::new();
    for oct in 0..=255u8 {
        if !wafer.active_mask[oct as usize] {
            continue;
        }
        let ip = wafer.ip_at(oct);
        if let Some(h) = snap.hosts.get(&ip) {
            if h.status.is_reachable() {
                alive_count += 1;
                if let Some(r) = h.last_rtt_ms {
                    rtts.push(r);
                }
            }
        }
    }
    rtts.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let med = if rtts.is_empty() {
        None
    } else {
        Some(rtts[rtts.len() / 2])
    };

    egui::Frame::new()
        .fill(p.bg_panel)
        .stroke(Stroke::new(1.0_f32, p.border))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(egui::Margin::same(12))
        .show(ui, |ui| {
            ui.set_width(wafer_card_content_width(card_w));
            // Frame::show hands us the parent's (horizontal) layout; stack the card explicitly.
            ui.vertical(|ui| {
                // Header: subnet + hosts up on the first line, group name + median RTT on the
                // second, each line's left text cut to whatever the right text leaves.
                let header_w = ui.available_width();
                let (hdr_rect, _) =
                    ui.allocate_exact_size(Vec2::new(header_w, 34.0), Sense::hover());
                let hp = ui.painter_at(hdr_rect);
                let row1 = hdr_rect.top() + 8.0;
                let row2 = hdr_rect.top() + 26.0;
                hp.circle_filled(Pos2::new(hdr_rect.left() + 5.0, row1), 3.8, gcol);
                let up = hp.text(
                    Pos2::new(hdr_rect.right(), row1),
                    Align2::RIGHT_CENTER,
                    format!("{} up", alive_count),
                    mono(10.5),
                    if alive_count > 0 {
                        p.emerald
                    } else {
                        p.text_muted
                    },
                );
                paint_elided(
                    &hp,
                    Pos2::new(hdr_rect.left() + 16.0, row1),
                    Align2::LEFT_CENTER,
                    wafer.title.as_str(),
                    mono(12.0),
                    p.text_primary,
                    up.left() - hdr_rect.left() - 26.0,
                );
                let med_left = match med {
                    Some(m) => hp
                        .text(
                            Pos2::new(hdr_rect.right(), row2),
                            Align2::RIGHT_CENTER,
                            format!("med {}", format_rtt(Some(m))),
                            mono(10.0),
                            p.text_secondary,
                        )
                        .left(),
                    None => hdr_rect.right(),
                };
                paint_elided(
                    &hp,
                    Pos2::new(hdr_rect.left() + 16.0, row2),
                    Align2::LEFT_CENTER,
                    wafer.group_name.as_str(),
                    sans(10.5),
                    p.text_secondary,
                    med_left - hdr_rect.left() - 26.0,
                );

                ui.add_space(8.0);

                // 16x16 Silicon Wafer Grid
                let axis_left = GRID_AXIS_LEFT;
                let axis_top = GRID_AXIS_TOP;
                let gap = GRID_GAP;
                let m = wafer_grid_metrics(ui.available_width(), grid_max_h);

                // Centre the grid in a wide card rather than leaving the space beside it empty.
                let (row_rect, _) = ui.allocate_exact_size(
                    Vec2::new(ui.available_width(), axis_top + m.grid_h),
                    Sense::hover(),
                );
                let grid_rect = Rect::from_center_size(
                    row_rect.center(),
                    Vec2::new(axis_left + m.grid_w, axis_top + m.grid_h),
                );
                let resp = ui.interact(
                    grid_rect,
                    ui.id().with(("wafer_grid", &wafer.title)),
                    Sense::click(),
                );
                let painter = ui.painter_at(grid_rect);
                let origin = grid_rect.left_top() + Vec2::new(axis_left, axis_top);

                // Column hex indices 0..F
                for col in 0..16usize {
                    let cx = origin.x + col as f32 * (m.cell_w + gap) + m.cell_w * 0.5;
                    painter.text(
                        Pos2::new(cx, grid_rect.top() + 5.0),
                        Align2::CENTER_CENTER,
                        format!("{:X}", col),
                        mono(8.5),
                        p.text_muted,
                    );
                }
                // Row hex indices 00..F0
                for row in 0..16usize {
                    let cy = origin.y + row as f32 * (m.cell_h + gap) + m.cell_h * 0.5;
                    painter.text(
                        Pos2::new(grid_rect.left() + 8.0, cy),
                        Align2::CENTER_CENTER,
                        format!("{:X}0", row),
                        mono(8.5),
                        p.text_muted,
                    );
                }

                let hover_pos = resp.hover_pos();
                let mut hovered_cell: Option<(u8, Rect)> = None;

                for idx in 0..256usize {
                    let row = idx / 16;
                    let col = idx % 16;
                    let x = origin.x + col as f32 * (m.cell_w + gap);
                    let y = origin.y + row as f32 * (m.cell_h + gap);
                    let crect =
                        Rect::from_min_size(Pos2::new(x, y), Vec2::new(m.cell_w, m.cell_h));
                    let oct = idx as u8;

                    if !wafer.active_mask[idx] {
                        painter.rect_filled(crect, CornerRadius::same(2), p.cell_masked);
                        continue;
                    }

                    let ip = wafer.ip_at(oct);
                    let is_hovered = hover_pos.map(|hp| crect.contains(hp)).unwrap_or(false);
                    if is_hovered {
                        hovered_cell = Some((oct, crect));
                    }

                    let is_selected = *selected_host == Some(ip);
                    let ann = annotations.get(&ip);
                    let is_pinned = ann.map(|a| a.pinned).unwrap_or(false);

                    let fill = if let Some(host) = snap.hosts.get(&ip) {
                        let matches = filter.matches(host, ann);
                        match host.status {
                            HostStatus::Alive | HostStatus::Degraded => {
                                let base = p.rtt_color(host.last_rtt_ms, host.status);
                                if filter_active && !matches && !is_selected {
                                    with_alpha(base, 42)
                                } else {
                                    base
                                }
                            }
                            HostStatus::Down => {
                                if host.ever_seen {
                                    with_alpha(p.crimson, if filter_active && !matches { 40 } else { 150 })
                                } else {
                                    p.cell_idle
                                }
                            }
                            HostStatus::Unknown => p.cell_idle,
                        }
                    } else {
                        p.cell_idle
                    };

                    painter.rect_filled(crect, CornerRadius::same(2), fill);

                    if is_pinned {
                        painter.circle_filled(
                            Pos2::new(crect.right() - 2.5, crect.top() + 2.5),
                            1.8,
                            Color32::WHITE,
                        );
                    }

                    if is_selected {
                        painter.rect_stroke(
                            crect.expand(1.2),
                            CornerRadius::same(3),
                            Stroke::new(1.6_f32, p.text_primary),
                            egui::StrokeKind::Outside,
                        );
                    } else if is_hovered {
                        painter.rect_stroke(
                            crect.expand(0.8),
                            CornerRadius::same(3),
                            Stroke::new(1.2_f32, p.accent),
                            egui::StrokeKind::Outside,
                        );
                    }
                }

                if resp.clicked() {
                    if let Some((oct, _)) = hovered_cell {
                        *selected_host = Some(wafer.ip_at(oct));
                    }
                }

                // Compact inline footer readout under wafer showing hovered cell live!
                ui.add_space(6.0);
                if let Some((oct, _)) = hovered_cell {
                    let ip = wafer.ip_at(oct);
                    if let Some(h) = snap.hosts.get(&ip) {
                        let ann = annotations.get(&ip);
                        let nm = h.display_name(ann);
                        let extra = if !nm.is_empty() {
                            Some(nm)
                        } else {
                            h.vendor.as_deref()
                        };
                        ui.horizontal(|ui| {
                            ui.label(egui::RichText::new(ip.to_string()).font(mono(10.5)).color(p.text_primary));
                            ui.label(
                                egui::RichText::new(format_rtt(h.last_rtt_ms))
                                    .font(mono(10.5))
                                    .color(p.rtt_color(h.last_rtt_ms, h.status)),
                            );
                            if let Some(extra) = extra {
                                ui.add(
                                    egui::Label::new(
                                        egui::RichText::new(extra)
                                            .font(sans(10.5))
                                            .color(p.text_secondary),
                                    )
                                    .truncate(),
                                );
                            }
                        });
                    }
                } else {
                    ui.add(
                        egui::Label::new(
                            egui::RichText::new("Hover or click any cell (.1 – .254) to inspect")
                                .font(sans(10.0))
                                .color(p.text_muted),
                        )
                        .truncate(),
                    );
                }
            });
        });
}

pub fn paint_mini_sparkline(
    painter: &egui::Painter,
    rect: Rect,
    host: &crate::model::HostTelemetry,
    color: Color32,
    p: &Palette,
) {
    if host.history.is_empty() {
        painter.line_segment(
            [
                Pos2::new(rect.left(), rect.center().y),
                Pos2::new(rect.right(), rect.center().y),
            ],
            Stroke::new(1.0_f32, with_alpha(p.border_strong, 120)),
        );
        return;
    }

    let samples: Vec<Option<f32>> = host.history.iter().rev().take(24).copied().map(|s| s.rtt_ms).collect();
    let samples: Vec<Option<f32>> = samples.into_iter().rev().collect();
    let max_val = samples
        .iter()
        .flatten()
        .copied()
        .fold(2.0f32, f32::max)
        .max(2.0);
    let n = samples.len().max(2);

    let mut seg: Vec<Pos2> = Vec::new();
    for (i, sample) in samples.iter().enumerate() {
        let x = rect.left() + (i as f32 / (n - 1) as f32) * rect.width();
        match sample {
            Some(v) => {
                let norm = (v / (max_val * 1.15)).clamp(0.0, 1.0);
                let y = rect.bottom() - norm * rect.height();
                seg.push(Pos2::new(x, y));
            }
            None => {
                if seg.len() >= 2 {
                    painter.add(egui::Shape::line(seg.clone(), Stroke::new(1.3_f32, color)));
                }
                seg.clear();
                painter.circle_filled(Pos2::new(x, rect.bottom() - 1.5), 1.4, p.crimson);
            }
        }
    }
    if seg.len() >= 2 {
        painter.add(egui::Shape::line(seg, Stroke::new(1.3_f32, color)));
    } else if seg.len() == 1 {
        painter.circle_filled(seg[0], 1.8, color);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deck_columns_fit_available_width() {
        for w in (0..=2400).map(|w| w as f32 * 0.5) {
            let (cols, card_w) = wafer_deck_columns(w, 99);
            assert!((1..=CARD_MAX_COLS).contains(&cols));
            assert!(card_w >= 0.0);
            if w >= CARD_MIN_W {
                let total = cols as f32 * card_w + (cols - 1) as f32 * CARD_GAP;
                assert!(total <= w + 1e-3, "w={w} cols={cols} card_w={card_w}");
                assert!(card_w >= CARD_MIN_W, "w={w} card_w={card_w}");
            }
        }
        // Two minimum-width cards plus a gap is exactly enough for two columns.
        assert_eq!(wafer_deck_columns(2.0 * CARD_MIN_W + CARD_GAP, 99).0, 2);
        assert_eq!(
            wafer_deck_columns(2.0 * CARD_MIN_W + CARD_GAP - 1.0, 99).0,
            1
        );
        assert_eq!(wafer_deck_columns(5000.0, 99).0, 3);
    }

    #[test]
    fn grid_fits_inside_card_content() {
        for w in (0..=1600).map(|w| w as f32 * 0.5) {
            let (_, card_w) = wafer_deck_columns(w, 99);
            let content = wafer_card_content_width(card_w);
            for max_h in [GRID_MIN_H, 340.0, 517.0, 900.0] {
                let m = wafer_grid_metrics(content, max_h);
                assert!(m.cell_h >= GRID_MIN_CELL && m.cell_w >= m.cell_h);
                assert!(m.cell_w <= m.cell_h * CELL_MAX_ASPECT);
                assert!(m.grid_h <= max_h);
                if content >= GRID_AXIS_LEFT + GRID_MIN_CELL * 16.0 + GRID_GAP * 15.0 {
                    assert!(
                        GRID_AXIS_LEFT + m.grid_w <= content + 1e-3,
                        "w={w} content={content} grid_w={}",
                        m.grid_w
                    );
                }
            }
        }
    }

    #[test]
    fn grid_scales_with_the_window() {
        // Taller window: taller cells. Wider card: wider cells, up to the aspect limit.
        let small = wafer_grid_metrics(900.0, 300.0);
        let tall = wafer_grid_metrics(900.0, 600.0);
        assert!(tall.cell_h > small.cell_h && tall.grid_h > small.grid_h);
        let narrow = wafer_grid_metrics(500.0, 600.0);
        let wide = wafer_grid_metrics(900.0, 600.0);
        assert!(wide.cell_w > narrow.cell_w);
        // Fills the card width when the aspect limit allows it.
        assert!(wide.grid_w > 900.0 - GRID_AXIS_LEFT - 16.0);
        // A narrow card keeps square cells rather than tall thin ones.
        let m = wafer_grid_metrics(260.0, 900.0);
        assert_eq!(m.cell_w, m.cell_h);
        // No fixed ceiling: a very large window keeps growing the grid.
        assert!(wafer_grid_metrics(3000.0, 1500.0).grid_h > 1400.0);
    }

    #[test]
    fn grid_height_follows_the_view() {
        // One row of wafers takes what is left under the endpoint cards.
        assert_eq!(
            wafer_grid_max_height(800.0, 150.0, 114.0, true),
            650.0 - 114.0
        );
        // Several rows: each card may use one whole view.
        assert_eq!(
            wafer_grid_max_height(800.0, 150.0, 114.0, false),
            800.0 - 114.0
        );
        // A short window scrolls instead of shrinking the grid to nothing.
        assert_eq!(wafer_grid_max_height(200.0, 150.0, 114.0, true), GRID_MIN_H);
    }

    #[test]
    fn card_content_width_never_negative() {
        assert_eq!(wafer_card_content_width(10.0), 0.0);
        assert_eq!(wafer_card_content_width(300.0), 274.0);
    }

    #[test]
    fn few_wafers_fill_the_row() {
        let (cols, card_w) = wafer_deck_columns(760.0, 1);
        assert_eq!(cols, 1);
        assert_eq!(card_w, 760.0);
        let (cols, card_w) = wafer_deck_columns(1200.0, 2);
        assert_eq!(cols, 2);
        assert_eq!(card_w, ((1200.0 - CARD_GAP) / 2.0_f32).floor());
        assert_eq!(wafer_deck_columns(1200.0, 0).0, 1);
    }
}
