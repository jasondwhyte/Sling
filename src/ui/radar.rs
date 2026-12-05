use crate::filter::HostFilter;
use crate::model::{service_name, EngineSnapshot, HostAnnotation, HostStatus, HostTelemetry};
use crate::ui::theme::{format_rtt, mono, paint_glow_dot, sans, with_alpha, Palette};
use eframe::egui::{self, Align2, Color32, CornerRadius, Pos2, Rect, Sense, Stroke, Vec2};
use std::collections::HashMap;
use std::f32::consts::TAU;
use std::net::IpAddr;
use std::time::Instant;

#[derive(Default)]
pub struct RadarViewState {
    /// Smoothed normalized radial positions per IP for silky 60fps spring drift.
    pub smooth_radius: HashMap<IpAddr, f32>,
    pub sweep_angle: f32,
}

/// Logarithmic RTT mapping into [0.10, 0.94] normalized radar radius.
/// Ring markers sit at 1ms, 5ms, 25ms, 100ms, 250ms.
pub fn log_rtt_radius(rtt_ms: f32) -> f32 {
    let clamped = rtt_ms.clamp(0.15, 350.0);
    // log10(0.15) = -0.824, log10(350) = 2.544
    let lo = 0.15f32.log10();
    let hi = 350.0f32.log10();
    let t = ((clamped.log10() - lo) / (hi - lo)).clamp(0.0, 1.0);
    0.11 + t * 0.83
}

#[allow(clippy::too_many_arguments)]
pub fn render_orbital_radar(
    ui: &mut egui::Ui,
    snap: &EngineSnapshot,
    annotations: &HashMap<IpAddr, HostAnnotation>,
    filter: &HostFilter,
    selected_host: &mut Option<IpAddr>,
    radar_state: &mut RadarViewState,
    p: &Palette,
    dt: f32,
) {
    let available = ui.available_size();
    let (rect, response) = ui.allocate_exact_size(available, Sense::click_and_drag());
    let painter = ui.painter_at(rect);

    // Matte canvas surface
    painter.rect_filled(rect, CornerRadius::ZERO, p.bg_canvas);

    let center = rect.center();

    // Group sector labels sit outside the bezel; lay them out first so the radius can leave
    // room for them inside the canvas.
    let num_groups = snap.group_meta.len().max(1);
    let sector_span = TAU / num_groups as f32;
    let start_offset = -std::f32::consts::FRAC_PI_2; // 12 o'clock
    let sector_labels: Vec<(f32, Color32, std::sync::Arc<egui::Galley>)> = snap
        .group_meta
        .iter()
        .enumerate()
        .map(|(gi, (_gid, gname, gaccent))| {
            let a_mid = start_offset + (gi as f32 + 0.5) * sector_span;
            let gcol = p.group_color(*gaccent);
            let alive_in_g = snap
                .hosts
                .values()
                .filter(|h| h.group_index == gi && h.status.is_reachable())
                .count();
            let galley = sector_label_galley(ui, gname, alive_in_g, gcol);
            (a_mid, gcol, galley)
        })
        .collect();
    let label_extents: Vec<(f32, f32)> = sector_labels
        .iter()
        .map(|(a, _, g)| (a.cos(), g.size().x))
        .collect();
    let base_r = rect.width().min(rect.height()) * 0.5 - 38.0;
    let max_r = base_r
        .min(radius_fitting_labels(rect.width() * 0.5, &label_extents))
        .max(60.0);
    let now = Instant::now();

    // Subtle radial background gradient rings in Obsidian mode
    if p.dark {
        painter.circle_filled(center, max_r * 1.03, Color32::from_rgba_unmultiplied(14, 20, 32, 190));
        painter.circle_filled(center, max_r * 0.68, Color32::from_rgba_unmultiplied(16, 24, 39, 130));
        painter.circle_filled(center, max_r * 0.34, Color32::from_rgba_unmultiplied(16, 185, 129, 12));
    } else {
        painter.circle_filled(center, max_r * 1.03, Color32::from_rgba_unmultiplied(255, 255, 255, 210));
    }

    // Concentric logarithmic RTT rings
    let rings: &[(f32, &str)] = &[
        (1.0, "1ms"),
        (5.0, "5ms"),
        (25.0, "25ms"),
        (100.0, "100ms"),
        (250.0, "250ms"),
    ];

    // On a small radar adjacent ring labels collide; skip a label that would overlap the
    // previous one (the ring itself is still drawn).
    let mut last_label_r: Option<f32> = None;
    let mut ring_label_rects: Vec<Rect> = Vec::new();
    for &(ms, label) in rings {
        let r = log_rtt_radius(ms) * max_r;
        painter.circle_stroke(center, r, Stroke::new(1.0_f32, p.graticule));
        if last_label_r.is_some_and(|prev| r - prev < RING_LABEL_MIN_GAP) {
            continue;
        }
        last_label_r = Some(r);
        let lbl_pos = Pos2::new(center.x + 5.0, center.y - r + 2.0);
        ring_label_rects.push(painter.text(
            lbl_pos,
            Align2::LEFT_TOP,
            label,
            mono(9.5),
            with_alpha(p.text_muted, 185),
        ));
    }

    // Outer timeout perimeter bezel
    painter.circle_stroke(center, max_r, Stroke::new(1.1_f32, p.border_strong));

    // Group angular sector dividers & perimeter labels
    for (gi, (a_mid, gcol, galley)) in sector_labels.into_iter().enumerate() {
        let a0 = start_offset + gi as f32 * sector_span;

        if num_groups > 1 {
            let p_in = Pos2::new(center.x + a0.cos() * (max_r * 0.09), center.y + a0.sin() * (max_r * 0.09));
            let p_out = Pos2::new(center.x + a0.cos() * max_r, center.y + a0.sin() * max_r);
            painter.line_segment([p_in, p_out], Stroke::new(1.0_f32, with_alpha(p.border_strong, 130)));
        }

        // Subtle curved arc accent along the outer bezel
        let arc_steps = 28usize;
        let pad = 0.035f32.min(sector_span * 0.08);
        let mut arc_pts = Vec::with_capacity(arc_steps + 1);
        for s in 0..=arc_steps {
            let f = s as f32 / arc_steps as f32;
            let ang = (a0 + pad) + f * (sector_span - pad * 2.0);
            arc_pts.push(Pos2::new(
                center.x + ang.cos() * (max_r + 2.5),
                center.y + ang.sin() * (max_r + 2.5),
            ));
        }
        painter.add(egui::Shape::line(arc_pts, Stroke::new(2.2_f32, with_alpha(gcol, 165))));

        let label_r = max_r + SECTOR_LABEL_GAP;
        let lpos = Pos2::new(center.x + a_mid.cos() * label_r, center.y + a_mid.sin() * label_r);
        let align = if a_mid.cos() > SIDE_LABEL_COS {
            Align2::LEFT_CENTER
        } else if a_mid.cos() < -SIDE_LABEL_COS {
            Align2::RIGHT_CENTER
        } else if a_mid.sin() < 0.0 {
            Align2::CENTER_BOTTOM
        } else {
            Align2::CENTER_TOP
        };
        // Safety net when the canvas is too small for the reserved room: keep the text inside.
        let mut lrect = align.anchor_size(lpos, galley.size());
        let x = clamp_span(lrect.left(), lrect.width(), rect.left() + SECTOR_LABEL_PAD, rect.right() - SECTOR_LABEL_PAD);
        let y = clamp_span(lrect.top(), lrect.height(), rect.top() + 2.0, rect.bottom() - 2.0);
        lrect = lrect.translate(Vec2::new(x - lrect.left(), y - lrect.top()));
        ring_label_rects.push(lrect);
        painter.galley(lrect.min, galley, gcol);
    }

    // Active CIDR sweep radar beam
    if snap.sweep_in_progress && !snap.paused {
        radar_state.sweep_angle = (radar_state.sweep_angle + dt * 2.4) % TAU;
        let beam_ang = radar_state.sweep_angle;
        // Trailing phosphor wedge (6 slices)
        for i in 0..8 {
            let frac = i as f32 / 8.0;
            let a1 = beam_ang - frac * 0.42;
            let a2 = beam_ang - (frac + 1.0 / 8.0) * 0.42;
            let alpha = ((1.0 - frac).powf(2.0) * if p.dark { 28.0 } else { 16.0 }) as u8;
            let tri = vec![
                center,
                Pos2::new(center.x + a1.cos() * max_r, center.y + a1.sin() * max_r),
                Pos2::new(center.x + a2.cos() * max_r, center.y + a2.sin() * max_r),
            ];
            painter.add(egui::Shape::convex_polygon(
                tri,
                with_alpha(p.cyan, alpha),
                Stroke::NONE,
            ));
        }
        let tip = Pos2::new(center.x + beam_ang.cos() * max_r, center.y + beam_ang.sin() * max_r);
        painter.line_segment([center, tip], Stroke::new(1.4_f32, with_alpha(p.cyan, 170)));
    }

    // Center origin node
    paint_glow_dot(&painter, center, 4.5, p.cyan, p.dark, 0.9);
    painter.circle_stroke(center, 11.0, Stroke::new(1.0_f32, with_alpha(p.cyan, 80)));

    // Compute visible host node positions & hit-testing
    let hover_pos = response.hover_pos();
    let mut hovered_ip: Option<(IpAddr, Pos2)> = None;
    let mut best_hover_dist = 15.0f32;
    let ease = 1.0 - (-dt.clamp(0.001, 0.1) * 7.5).exp();
    let filter_active = !filter.is_empty();

    // Collect renderable hosts (ever_seen OR explicit endpoints)
    let mut nodes: Vec<(&HostTelemetry, Pos2, f32, bool)> = Vec::new();
    let mut label_reqs: Vec<(LabelRequest, std::sync::Arc<egui::Galley>, Color32)> = Vec::new();
    let endpoint_count = snap
        .hosts
        .values()
        .filter(|h| h.is_explicit_endpoint)
        .count();
    for ip in &snap.host_order {
        let Some(host) = snap.hosts.get(ip) else {
            continue;
        };
        if !host.ever_seen && !host.is_explicit_endpoint {
            continue;
        }
        let target_r_norm = match host.status {
            HostStatus::Alive | HostStatus::Degraded => {
                log_rtt_radius(host.last_rtt_ms.unwrap_or(50.0))
            }
            HostStatus::Down => 0.995,
            HostStatus::Unknown => 0.96,
        };
        let entry_r = radar_state
            .smooth_radius
            .entry(*ip)
            .or_insert(target_r_norm);
        *entry_r += (target_r_norm - *entry_r) * ease;

        let g_start = start_offset + (host.group_index as f32) * sector_span;
        let margin = (sector_span * 0.08).min(0.14);
        let usable = (sector_span - margin * 2.0).max(0.05);
        let angle = g_start + margin + host.sector_slot * usable;

        let px = center.x + angle.cos() * (*entry_r * max_r);
        let py = center.y + angle.sin() * (*entry_r * max_r);
        let pos = Pos2::new(px, py);

        let ann = annotations.get(ip);
        let matches = filter.matches(host, ann);

        if let Some(hp) = hover_pos {
            let d = hp.distance(pos);
            if d < best_hover_dist {
                best_hover_dist = d;
                hovered_ip = Some((*ip, pos));
            }
        }
        nodes.push((host, pos, *entry_r, matches));
    }

    // Draw radial tether for selected or hovered host first (underneath dots)
    let focus_ip = hovered_ip.map(|(ip, _)| ip).or(*selected_host);
    if let Some(fip) = focus_ip {
        if let Some((host, pos, _, _)) = nodes.iter().find(|(h, _, _, _)| h.ip == fip) {
            let col = p.rtt_color(host.last_rtt_ms, host.status);
            painter.line_segment([center, *pos], Stroke::new(1.1_f32, with_alpha(col, 115)));
        }
    }

    // Render all host nodes
    for (host, pos, _, matches) in &nodes {
        let is_selected = *selected_host == Some(host.ip);
        let is_hovered = hovered_ip.map(|(ip, _)| ip) == Some(host.ip);
        let ann = annotations.get(&host.ip);
        let is_pinned = ann.map(|a| a.pinned).unwrap_or(false);

        let base_col = p.rtt_color(host.last_rtt_ms, host.status);
        let col = if filter_active && !matches && !is_selected {
            with_alpha(base_col, 38)
        } else {
            base_col
        };

        let base_radius = if is_selected || is_hovered {
            5.8
        } else if is_pinned || host.is_explicit_endpoint {
            4.6
        } else {
            3.8
        };

        // Fresh echo expanding ripple ring (< 650ms since reply)
        if *matches || !filter_active {
            if let Some(last_rx) = host.last_reply_at {
                let age = now.duration_since(last_rx).as_secs_f32();
                if age < 0.65 {
                    let t = age / 0.65;
                    let ripple_r = base_radius + t * 14.0;
                    let alpha = ((1.0 - t).powf(1.8) * 140.0) as u8;
                    painter.circle_stroke(*pos, ripple_r, Stroke::new(1.2_f32, with_alpha(base_col, alpha)));
                }
            }

            // Jitter stability halo
            if host.status.is_reachable() && host.jitter_ms > 2.0 {
                let j_r = base_radius + (host.jitter_ms.ln_1p() * 2.4).min(11.0);
                painter.circle_stroke(*pos, j_r, Stroke::new(1.0_f32, with_alpha(p.amber, 85)));
            }
        }

        let glow_strength = if filter_active && !matches && !is_selected {
            0.12
        } else if is_selected || is_hovered {
            1.35
        } else {
            0.9
        };
        paint_glow_dot(&painter, *pos, base_radius, col, p.dark, glow_strength);

        if is_selected {
            painter.circle_stroke(*pos, base_radius + 4.5, Stroke::new(1.5_f32, p.text_primary));
        } else if is_pinned {
            painter.circle_stroke(*pos, base_radius + 3.0, Stroke::new(1.1_f32, with_alpha(p.amber, 210)));
        }

        // Inline label for pinned, selected, hovered, or (when there are not too many and the
        // dish is big enough) explicit endpoints; placed after all nodes are drawn so labels
        // can avoid each other.
        let show_label = is_selected
            || is_hovered
            || is_pinned
            || (host.is_explicit_endpoint
                && endpoint_count <= 24
                && max_r >= ENDPOINT_LABEL_MIN_R
                && (*matches || !filter_active));
        if show_label {
            let name = host.display_name(ann);
            let short = if !name.is_empty() {
                truncate_label(name, 16)
            } else {
                host.ip.to_string()
            };
            let lbl = format!("{} {}", short, format_rtt(host.last_rtt_ms));
            let color = if is_selected || is_hovered {
                p.text_primary
            } else {
                p.text_secondary
            };
            let galley = painter.layout_no_wrap(lbl, mono(10.0), color);
            let priority = if is_selected || is_hovered {
                2
            } else if is_pinned {
                1
            } else {
                0
            };
            label_reqs.push((
                LabelRequest {
                    anchor: *pos,
                    gap: base_radius + 5.0,
                    size: galley.size(),
                    priority,
                },
                galley,
                color,
            ));
        }
    }

    // Place labels without overlapping each other or other nodes; a displaced label gets a
    // thin leader line back to its node, and one that fits nowhere is left out (hover it).
    let obstacles: Vec<Rect> = nodes
        .iter()
        .map(|(_, pos, _, _)| Rect::from_center_size(*pos, Vec2::splat(NODE_CLEARANCE)))
        .chain(ring_label_rects.iter().map(|r| r.expand(2.0)))
        .collect();
    let reqs: Vec<LabelRequest> = label_reqs.iter().map(|(r, _, _)| *r).collect();
    let placed = place_labels(&reqs, &obstacles, rect.shrink(4.0));
    for ((req, galley, color), slot) in label_reqs.into_iter().zip(placed) {
        let Some(lrect) = slot else {
            continue;
        };
        let natural_y = req.anchor.y - req.size.y * 0.5;
        if (lrect.top() - natural_y).abs() > 0.5 {
            let edge_x = if lrect.left() > req.anchor.x {
                lrect.left() - 1.0
            } else {
                lrect.right() + 1.0
            };
            painter.line_segment(
                [req.anchor, Pos2::new(edge_x, lrect.center().y)],
                Stroke::new(0.8_f32, with_alpha(color, 90)),
            );
        }
        // A soft plate keeps the text readable where it crosses rings, sector lines or glow.
        painter.rect_filled(
            lrect.expand2(Vec2::new(2.0, 0.5)),
            2.0,
            with_alpha(p.bg_canvas, 170),
        );
        painter.galley(lrect.min, galley, color);
    }

    // Handle clicks
    if response.clicked() {
        if let Some((ip, _)) = hovered_ip {
            *selected_host = Some(ip);
        }
    }

    // Top-left subtle telemetry legend badge inside canvas
    let badge_pos = rect.left_top() + Vec2::new(14.0, 12.0);
    painter.text(
        badge_pos,
        Align2::LEFT_TOP,
        "ORBITAL LATENCY RADAR",
        mono(10.0),
        p.text_muted,
    );
    painter.text(
        badge_pos + Vec2::new(0.0, 14.0),
        Align2::LEFT_TOP,
        "radius = log RTT  |  halo = jitter  |  ripple = echo",
        sans(10.0),
        with_alpha(p.text_muted, 190),
    );

    // Floating precision hover HUD card
    if let Some((ip, node_pos)) = hovered_ip {
        if let Some(host) = snap.hosts.get(&ip) {
            let ann = annotations.get(&ip);
            paint_hover_hud(&painter, rect, node_pos, host, ann, p);
        }
    }
}

/// Top-left corner of the hover HUD card: right of the anchor (flipped left near the right
/// edge), vertically centred on it and kept 8px inside `bounds`. If `bounds` is shorter than
/// the card, the card is pinned to the top margin instead of panicking in `clamp`.
fn hud_origin(bounds: Rect, anchor: Pos2, w: f32, h: f32) -> Pos2 {
    let mut x = anchor.x + 14.0;
    if x + w > bounds.right() - 8.0 {
        x = anchor.x - w - 14.0;
    }
    let min_y = bounds.top() + 8.0;
    let max_y = (bounds.bottom() - h - 8.0).max(min_y);
    let y = (anchor.y - h * 0.5).max(min_y).min(max_y);
    Pos2::new(x, y)
}

fn paint_hover_hud(
    painter: &egui::Painter,
    bounds: Rect,
    anchor: Pos2,
    host: &HostTelemetry,
    ann: Option<&HostAnnotation>,
    p: &Palette,
) {
    let w = 228.0;
    let has_services = !host.open_ports.is_empty();
    let h = if has_services { 96.0 } else { 78.0 };

    let card = Rect::from_min_size(hud_origin(bounds, anchor, w, h), Vec2::new(w, h));
    let bg = if p.dark {
        Color32::from_rgba_unmultiplied(12, 16, 24, 240)
    } else {
        Color32::from_rgba_unmultiplied(255, 255, 255, 246)
    };
    painter.rect_filled(card, CornerRadius::same(8), bg);
    painter.rect_stroke(card, CornerRadius::same(8), Stroke::new(1.0_f32, p.border_strong), egui::StrokeKind::Inside);

    let col = p.rtt_color(host.last_rtt_ms, host.status);
    let pad = card.left_top() + Vec2::new(10.0, 9.0);

    // Row 1: IP + RTT
    painter.text(pad, Align2::LEFT_TOP, host.ip.to_string(), mono(12.0), p.text_primary);
    painter.text(
        Pos2::new(card.right() - 10.0, pad.y),
        Align2::RIGHT_TOP,
        format_rtt(host.last_rtt_ms),
        mono(12.0),
        col,
    );

    // Row 2: Name / Vendor
    let name = host.display_name(ann);
    let sub = if !name.is_empty() {
        truncate_label(name, 26)
    } else if let Some(v) = host.vendor.as_deref() {
        truncate_label(v, 26)
    } else {
        host.group_name.clone()
    };
    painter.text(pad + Vec2::new(0.0, 17.0), Align2::LEFT_TOP, sub, sans(11.0), p.text_secondary);

    // Row 3: Jitter / Loss / Probe
    let metrics = format!(
        "JIT {:.1}ms  |  LOSS {:.0}%  |  {}",
        host.jitter_ms,
        host.recent_loss_pct(),
        host.probe_method.badge()
    );
    painter.text(pad + Vec2::new(0.0, 36.0), Align2::LEFT_TOP, metrics, mono(9.5), p.text_muted);

    // Row 4: Group + Device Kind
    let meta = format!("{} · {}", host.group_name, host.device_kind.label());
    painter.text(pad + Vec2::new(0.0, 52.0), Align2::LEFT_TOP, meta, sans(10.0), p.group_color(host.group_accent));

    if has_services {
        let svcs: Vec<String> = host
            .open_ports
            .iter()
            .take(5)
            .map(|&pt| format!("{}:{}", pt, service_name(pt)))
            .collect();
        painter.text(
            pad + Vec2::new(0.0, 68.0),
            Align2::LEFT_TOP,
            svcs.join("  "),
            mono(9.5),
            p.cyan,
        );
    }
}

/// A node label waiting to be placed.
#[derive(Debug, Clone, Copy)]
struct LabelRequest {
    /// Centre of the node the label belongs to.
    anchor: Pos2,
    /// Horizontal gap between the node centre and the label.
    gap: f32,
    size: Vec2,
    /// Higher goes first; 2 (selected / hovered) is always drawn, even if it must overlap.
    priority: u8,
}

/// Picks a spot for every label: beside its node on the right, else shifted up or down by
/// whole label heights, else the same on the left. A spot must stay inside `bounds` and must
/// not cover an already placed label or another node (`obstacles` are node rects; a label
/// may cover its own node's rect). Labels that fit nowhere get `None`, except priority 2.
fn place_labels(reqs: &[LabelRequest], obstacles: &[Rect], bounds: Rect) -> Vec<Option<Rect>> {
    let mut order: Vec<usize> = (0..reqs.len()).collect();
    order.sort_by(|&a, &b| {
        reqs[b]
            .priority
            .cmp(&reqs[a].priority)
            .then(reqs[a].anchor.y.total_cmp(&reqs[b].anchor.y))
    });
    let mut placed: Vec<Rect> = Vec::new();
    let mut out = vec![None; reqs.len()];
    for i in order {
        let r = reqs[i];
        let step = r.size.y + 1.0;
        let own = Rect::from_center_size(r.anchor, Vec2::splat(NODE_CLEARANCE));
        let candidate = |side: f32, k: i32| {
            let x = if side > 0.0 {
                r.anchor.x + r.gap
            } else {
                r.anchor.x - r.gap - r.size.x
            };
            Rect::from_min_size(
                Pos2::new(x, r.anchor.y - r.size.y * 0.5 + k as f32 * step),
                r.size,
            )
        };
        let fits = |c: &Rect| {
            bounds.contains_rect(*c)
                && !placed.iter().any(|p| p.shrink(0.5).intersects(*c))
                && !obstacles
                    .iter()
                    .any(|o| *o != own && o.shrink(1.0).intersects(*c))
        };
        let mut found = None;
        'search: for side in [1.0f32, -1.0] {
            for k in [0, -1, 1, -2, 2, -3, 3] {
                let c = candidate(side, k);
                if fits(&c) {
                    found = Some(c);
                    break 'search;
                }
            }
        }
        if found.is_none() && r.priority >= 2 {
            found = Some(candidate(1.0, 0));
        }
        if let Some(c) = found {
            placed.push(c);
        }
        out[i] = found;
    }
    out
}

/// Below this radar radius endpoint labels would cover most of the dish, so only selected,
/// hovered and pinned nodes are labelled.
const ENDPOINT_LABEL_MIN_R: f32 = 80.0;
/// Side of the square around a node that labels keep clear of: the dot plus most of its glow.
const NODE_CLEARANCE: f32 = 14.0;
/// Minimum radial distance between two drawn ring labels (mono 9.5 is ~12 px tall).
const RING_LABEL_MIN_GAP: f32 = 13.0;
/// Gap between the bezel and a sector label.
const SECTOR_LABEL_GAP: f32 = 16.0;
/// Minimum distance between a sector label and the canvas edge.
const SECTOR_LABEL_PAD: f32 = 6.0;
/// Sector labels wider than this get their group name truncated with an ellipsis.
const SECTOR_LABEL_MAX_W: f32 = 120.0;
/// Labels whose direction has |cos| above this are anchored beside the bezel (left/right).
const SIDE_LABEL_COS: f32 = 0.25;

/// Lay out "<group> (<alive>)", truncating the group name until it fits `SECTOR_LABEL_MAX_W`.
fn sector_label_galley(ui: &egui::Ui, gname: &str, alive: usize, col: Color32) -> std::sync::Arc<egui::Galley> {
    let full = gname.chars().count();
    let mut chars = full;
    loop {
        let name = if chars >= full { gname.to_string() } else { truncate_label(gname, chars) };
        let galley = ui.fonts(|f| f.layout_no_wrap(format!("{} ({})", name, alive), sans(11.0), col));
        if galley.size().x <= SECTOR_LABEL_MAX_W || chars <= 2 {
            return galley;
        }
        chars -= 1;
    }
}

/// Largest radar radius for which every side-anchored sector label, given as
/// `(cos(angle), width)`, fits horizontally within `half_w` of the canvas centre
/// (label starts `SECTOR_LABEL_GAP` past the bezel and keeps `SECTOR_LABEL_PAD` to the edge).
/// Returns infinity when no label is side-anchored.
fn radius_fitting_labels(half_w: f32, labels: &[(f32, f32)]) -> f32 {
    labels
        .iter()
        .filter(|(c, _)| c.abs() > SIDE_LABEL_COS)
        .map(|&(c, w)| (half_w - SECTOR_LABEL_PAD - w) / c.abs() - SECTOR_LABEL_GAP)
        .fold(f32::INFINITY, f32::min)
}

/// Start of a span of length `len` moved as little as possible to lie within `[lo, hi]`.
/// If the span is longer than the range it starts at `lo` (never panics like `f32::clamp`).
fn clamp_span(start: f32, len: f32, lo: f32, hi: f32) -> f32 {
    if len >= hi - lo {
        lo
    } else {
        start.max(lo).min(hi - len)
    }
}

fn truncate_label(s: &str, max_chars: usize) -> String {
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

    #[test]
    fn side_labels_fit_inside_canvas_at_fitted_radius() {
        let half_w = 220.0;
        // Two groups: labels at 3 and 9 o'clock.
        let labels = [(1.0, 70.0), (-1.0, 50.0)];
        let r = radius_fitting_labels(half_w, &labels);
        assert_eq!(r, 220.0 - 6.0 - 70.0 - 16.0);
        for &(c, w) in &labels {
            let start = c * (r + SECTOR_LABEL_GAP);
            let outer = start.abs() + w;
            assert!(outer <= half_w - SECTOR_LABEL_PAD + 1e-3);
        }
        // Four groups: diagonal labels need less radius reduction than horizontal ones.
        let d = std::f32::consts::FRAC_1_SQRT_2;
        let r4 = radius_fitting_labels(half_w, &[(d, 70.0), (d, 70.0), (-d, 70.0), (-d, 70.0)]);
        assert!(r4 > r);
        assert!(d * (r4 + SECTOR_LABEL_GAP) + 70.0 <= half_w - SECTOR_LABEL_PAD + 1e-3);
    }

    #[test]
    fn centred_labels_do_not_constrain_radius() {
        assert_eq!(radius_fitting_labels(200.0, &[(0.0, 300.0), (0.2, 90.0)]), f32::INFINITY);
        assert_eq!(radius_fitting_labels(200.0, &[]), f32::INFINITY);
    }

    #[test]
    fn clamp_span_keeps_inside_and_never_inverts() {
        assert_eq!(clamp_span(-10.0, 50.0, 0.0, 100.0), 0.0);
        assert_eq!(clamp_span(80.0, 50.0, 0.0, 100.0), 50.0);
        assert_eq!(clamp_span(20.0, 50.0, 0.0, 100.0), 20.0);
        // Span longer than the range, or an inverted range: pinned to lo, no panic.
        assert_eq!(clamp_span(20.0, 150.0, 0.0, 100.0), 0.0);
        assert_eq!(clamp_span(20.0, 5.0, 10.0, 0.0), 10.0);
    }

    #[test]
    fn hud_origin_centres_on_anchor_and_flips_near_right_edge() {
        let bounds = Rect::from_min_max(Pos2::new(0.0, 0.0), Pos2::new(800.0, 600.0));
        let o = hud_origin(bounds, Pos2::new(100.0, 300.0), 228.0, 78.0);
        assert_eq!(o, Pos2::new(114.0, 261.0));
        let o = hud_origin(bounds, Pos2::new(700.0, 300.0), 228.0, 78.0);
        assert_eq!(o.x, 700.0 - 228.0 - 14.0);
    }

    #[test]
    fn hud_origin_stays_inside_vertical_bounds() {
        let bounds = Rect::from_min_max(Pos2::new(0.0, 50.0), Pos2::new(800.0, 600.0));
        assert_eq!(hud_origin(bounds, Pos2::new(100.0, 52.0), 228.0, 96.0).y, 58.0);
        assert_eq!(hud_origin(bounds, Pos2::new(100.0, 598.0), 228.0, 96.0).y, 600.0 - 96.0 - 8.0);
    }

    #[test]
    fn hud_origin_does_not_panic_when_bounds_shorter_than_card() {
        let bounds = Rect::from_min_max(Pos2::new(0.0, 100.0), Pos2::new(800.0, 160.0));
        let o = hud_origin(bounds, Pos2::new(100.0, 130.0), 228.0, 96.0);
        assert_eq!(o.y, 108.0);
        let zero = Rect::from_min_max(Pos2::new(0.0, 0.0), Pos2::new(0.0, 0.0));
        let _ = hud_origin(zero, Pos2::new(0.0, 0.0), 228.0, 96.0);
    }

    fn req(x: f32, y: f32, priority: u8) -> LabelRequest {
        LabelRequest {
            anchor: Pos2::new(x, y),
            gap: 8.0,
            size: Vec2::new(90.0, 12.0),
            priority,
        }
    }

    #[test]
    fn labels_never_overlap_each_other() {
        let bounds = Rect::from_min_size(Pos2::ZERO, Vec2::new(600.0, 600.0));
        // Six endpoints at nearly the same latency and angle: the case from the screenshot.
        let reqs: Vec<LabelRequest> = (0..6)
            .map(|i| req(200.0 + i as f32 * 3.0, 300.0 + i as f32 * 4.0, 0))
            .collect();
        let placed = place_labels(&reqs, &[], bounds);
        let rects: Vec<Rect> = placed.iter().flatten().copied().collect();
        assert_eq!(rects.len(), 6, "there is room for all of them");
        for (i, a) in rects.iter().enumerate() {
            assert!(bounds.contains_rect(*a));
            for b in &rects[i + 1..] {
                assert!(!a.shrink(0.5).intersects(*b), "{:?} overlaps {:?}", a, b);
            }
        }
    }

    #[test]
    fn labels_avoid_other_nodes_and_drop_when_crowded() {
        // Room for exactly one label row on the right and none on the left.
        let bounds = Rect::from_min_size(Pos2::ZERO, Vec2::new(200.0, 14.0));
        let reqs = vec![req(50.0, 7.0, 0), req(52.0, 7.0, 0), req(54.0, 7.0, 2)];
        let placed = place_labels(&reqs, &[], bounds);
        assert!(placed[2].is_some(), "the selected label is always drawn");
        assert_eq!(
            placed.iter().filter(|p| p.is_some()).count(),
            1,
            "the others do not fit"
        );

        let node = Rect::from_center_size(Pos2::new(120.0, 20.0), Vec2::splat(NODE_CLEARANCE));
        let wide = Rect::from_min_size(Pos2::ZERO, Vec2::new(400.0, 200.0));
        let placed = place_labels(&[req(50.0, 20.0, 0)], &[node], wide);
        assert!(!placed[0].unwrap().intersects(node.shrink(1.0)));
    }
}
