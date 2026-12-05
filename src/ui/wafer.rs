use crate::filter::HostFilter;
use crate::model::{EndpointCardGroup, EngineSnapshot, HostAnnotation, HostStatus, WaferBlock};
use crate::ui::theme::{
    format_rtt, lerp_color, mono, paint_device_glyph, paint_elided, paint_glow_dot, sans,
    with_alpha, Palette,
};
use eframe::egui::{self, Align2, Color32, CornerRadius, Pos2, Rect, Sense, Stroke, Vec2};
use std::collections::HashMap;
use std::net::IpAddr;
use std::time::Instant;

pub fn render_wafer_deck(
    ui: &mut egui::Ui,
    snap: &EngineSnapshot,
    annotations: &HashMap<IpAddr, HostAnnotation>,
    filter: &HostFilter,
    selected_host: &mut Option<IpAddr>,
    p: &Palette,
) {
    let now = Instant::now();
    let filter_active = !filter.is_empty();

    egui::Frame::new()
        .fill(p.bg_canvas)
        .inner_margin(egui::Margin::symmetric(14, 12))
        .show(ui, |ui| {
            let view_h = ui.available_height();
            egui::ScrollArea::vertical()
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    // Section 1: Explicit Endpoint Beacons (e.g., Global Edge / WAN targets)
                    for eg in &snap.endpoint_groups {
                        render_endpoint_group_card(ui, eg, snap, annotations, filter, filter_active, selected_host, p, now);
                        ui.add_space(12.0);
                    }

                    // Section 2: 16x16 /24 Subnet Silicon Wafers
                    if !snap.wafers.is_empty() {
                        let (cols, card_w) =
                            wafer_deck_columns(ui.available_width(), snap.wafers.len());
                        let used_h = ui.cursor().top() - ui.min_rect().top();
                        let grid_max =
                            wafer_grid_max_side(view_h - used_h, snap.wafers.len() <= cols);

                        for chunk in snap.wafers.chunks(cols) {
                            ui.horizontal_top(|ui| {
                                ui.spacing_mut().item_spacing.x = CARD_GAP;
                                for wafer in chunk {
                                    render_single_wafer_card(
                                        ui,
                                        wafer,
                                        card_w,
                                        grid_max,
                                        snap,
                                        annotations,
                                        filter,
                                        filter_active,
                                        selected_host,
                                        p,
                                        now,
                                    );
                                }
                            });
                            ui.add_space(12.0);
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
    now: Instant,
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
                        let flash = host
                            .last_reply_at
                            .map(|t| {
                                (1.0 - (now.duration_since(t).as_secs_f32() / 0.42)).clamp(0.0, 1.0)
                            })
                            .unwrap_or(0.0);

                        let bg = if is_selected {
                            p.bg_hover
                        } else if resp.hovered() {
                            lerp_color(p.bg_elevated, p.bg_hover, 0.7)
                        } else {
                            p.bg_elevated
                        };
                        let border_col = if is_selected {
                            p.accent
                        } else if flash > 0.05 && (!filter_active || matches) {
                            lerp_color(p.border, col, flash * 0.55)
                        } else {
                            p.border
                        };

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

const CARD_GAP: f32 = 12.0;
const CARD_MIN_W: f32 = 286.0;
const CARD_MAX_COLS: usize = 3;
/// Horizontal space a wafer card's frame adds around its content: 2 x 12 px inner margin
/// plus 2 x 1 px stroke (egui 0.31 includes the stroke in the frame's size).
const CARD_CHROME_W: f32 = 26.0;
const GRID_AXIS_LEFT: f32 = 18.0;
const GRID_AXIS_TOP: f32 = 14.0;
const GRID_GAP: f32 = 2.2;
const GRID_MAX_SIDE: f32 = 340.0;
/// Largest grid side when a single row of wafers can grow into spare height.
const GRID_FILL_MAX_SIDE: f32 = 560.0;
/// Height a wafer card adds around its grid: frame margins and stroke, the two-line header,
/// the column-index strip, the footer line and spacing (measured from the rendered card).
const WAFER_CARD_CHROME_H: f32 = 114.0;
const GRID_MIN_CELL: f32 = 4.0;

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

/// Upper bound on the grid side. Several rows of wafers keep the standard size so the deck
/// scrolls evenly; a single row grows to fill the height left in the view, up to
/// `GRID_FILL_MAX_SIDE`, instead of leaving an empty band under the cards.
fn wafer_grid_max_side(remaining_h: f32, single_row: bool) -> f32 {
    if !single_row {
        return GRID_MAX_SIDE;
    }
    (remaining_h - WAFER_CARD_CHROME_H).clamp(GRID_MAX_SIDE, GRID_FILL_MAX_SIDE)
}

/// Cell size and total grid side (without axis labels) for a 16x16 wafer grid that must fit
/// in `content_w` together with the row-label column, and be at most `max_side`.
fn wafer_grid_metrics(content_w: f32, max_side: f32) -> (f32, f32) {
    let side = (content_w - GRID_AXIS_LEFT).min(max_side);
    let cell = ((side - GRID_GAP * 15.0) / 16.0).floor().max(GRID_MIN_CELL);
    (cell, cell * 16.0 + GRID_GAP * 15.0)
}

#[allow(clippy::too_many_arguments)]
fn render_single_wafer_card(
    ui: &mut egui::Ui,
    wafer: &WaferBlock,
    card_w: f32,
    grid_max: f32,
    snap: &EngineSnapshot,
    annotations: &HashMap<IpAddr, HostAnnotation>,
    filter: &HostFilter,
    filter_active: bool,
    selected_host: &mut Option<IpAddr>,
    p: &Palette,
    now: Instant,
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
                let (cell_sz, actual_grid) = wafer_grid_metrics(ui.available_width(), grid_max);

                // Centre the grid in a wide card rather than leaving the space beside it empty.
                let (row_rect, _) = ui.allocate_exact_size(
                    Vec2::new(ui.available_width(), axis_top + actual_grid),
                    Sense::hover(),
                );
                let grid_rect = Rect::from_center_size(
                    row_rect.center(),
                    Vec2::new(axis_left + actual_grid, axis_top + actual_grid),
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
                    let cx = origin.x + col as f32 * (cell_sz + gap) + cell_sz * 0.5;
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
                    let cy = origin.y + row as f32 * (cell_sz + gap) + cell_sz * 0.5;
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
                    let x = origin.x + col as f32 * (cell_sz + gap);
                    let y = origin.y + row as f32 * (cell_sz + gap);
                    let crect = Rect::from_min_size(Pos2::new(x, y), Vec2::splat(cell_sz));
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

                    let (fill, glow_flash) = if let Some(host) = snap.hosts.get(&ip) {
                        let matches = filter.matches(host, ann);
                        let flash = host
                            .last_reply_at
                            .map(|t| {
                                (1.0 - (now.duration_since(t).as_secs_f32() / 0.45)).clamp(0.0, 1.0)
                            })
                            .unwrap_or(0.0);

                        let c = match host.status {
                            HostStatus::Alive | HostStatus::Degraded => {
                                let base = p.rtt_color(host.last_rtt_ms, host.status);
                                if filter_active && !matches && !is_selected {
                                    with_alpha(base, 42)
                                } else if flash > 0.05 {
                                    lerp_color(base, Color32::WHITE, flash * if p.dark { 0.45 } else { 0.25 })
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
                        };
                        (c, if host.status.is_reachable() && (!filter_active || matches) { flash } else { 0.0 })
                    } else {
                        (p.cell_idle, 0.0)
                    };

                    painter.rect_filled(crect, CornerRadius::same(2), fill);

                    // Subtle phosphor glow halo on freshly echoed cells
                    if glow_flash > 0.12 && p.dark {
                        paint_glow_dot(
                            &painter,
                            crect.center(),
                            (cell_sz * 0.22).min(3.5),
                            fill,
                            true,
                            glow_flash,
                        );
                    }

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
        // From the narrowest card the deck produces (single pane at 840 px with the
        // inspector open is ~480 px; a 3-column row bottoms out at CARD_MIN_W) upward.
        for w in (0..=1600).map(|w| w as f32 * 0.5) {
            let (_, card_w) = wafer_deck_columns(w, 99);
            let content = wafer_card_content_width(card_w);
            let (cell, grid) = wafer_grid_metrics(content, GRID_MAX_SIDE);
            assert!(cell >= GRID_MIN_CELL);
            assert!((grid - (cell * 16.0 + GRID_GAP * 15.0)).abs() < 1e-3);
            assert!(grid <= GRID_MAX_SIDE);
            if content >= GRID_AXIS_LEFT + GRID_MIN_CELL * 16.0 + GRID_GAP * 15.0 {
                assert!(GRID_AXIS_LEFT + grid <= content + 1e-3, "w={w} content={content} grid={grid}");
            }
        }
    }

    #[test]
    fn single_row_grid_grows_into_spare_height() {
        assert_eq!(wafer_grid_max_side(2000.0, false), GRID_MAX_SIDE);
        assert_eq!(wafer_grid_max_side(100.0, true), GRID_MAX_SIDE);
        assert_eq!(
            wafer_grid_max_side(WAFER_CARD_CHROME_H + 450.0, true),
            450.0
        );
        assert_eq!(wafer_grid_max_side(5000.0, true), GRID_FILL_MAX_SIDE);
        // A grown grid is still limited by the card width.
        let (_, grid) = wafer_grid_metrics(300.0, GRID_FILL_MAX_SIDE);
        assert!(GRID_AXIS_LEFT + grid <= 300.0);
        let (_, grid) = wafer_grid_metrics(2000.0, 450.0);
        assert!(grid <= 450.0 && grid > 430.0);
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
