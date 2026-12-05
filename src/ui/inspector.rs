use crate::export::build_single_host_json;
use crate::model::{service_name, EngineSnapshot, HostAnnotation, HostTelemetry};
use crate::ui::theme::{
    format_rtt, mono, paint_device_glyph, paint_glow_dot, sans, with_alpha, Palette,
};
use eframe::egui::{self, Align2, Color32, CornerRadius, Pos2, Sense, Stroke, Vec2};
use std::collections::HashMap;
use std::net::IpAddr;

pub enum InspectorAction {
    None,
    Close,
    /// The pin toggle changed; persist immediately.
    AnnotationChanged,
    CopiedToast(String),
}

/// Normalize a raw alias edit buffer into the value stored in the annotation map.
pub fn normalize_alias(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// Write an alias into the annotation map without creating empty entries needlessly.
fn store_alias(annotations: &mut HashMap<IpAddr, HostAnnotation>, ip: IpAddr, alias: Option<String>) {
    match annotations.get_mut(&ip) {
        Some(entry) => entry.alias = alias,
        None => {
            if let Some(a) = alias {
                annotations.insert(
                    ip,
                    HostAnnotation {
                        alias: Some(a),
                        ..Default::default()
                    },
                );
            }
        }
    }
}

/// Persistent edit buffer for the inspector's alias field. It lives across frames (owned by
/// `SlingApp`) so spaces typed by the user survive while editing; the trimmed value is
/// written to the annotation map on every change but persisted to disk only on commit.
#[derive(Default)]
pub struct AliasEditState {
    /// Host whose alias the buffer currently holds.
    ip: Option<IpAddr>,
    buf: String,
    /// The buffer was edited since it was last seeded or committed.
    dirty: bool,
    /// A commit happened and the config file has not been written since.
    persist_pending: bool,
}

impl AliasEditState {
    /// Re-target the buffer at `selected` (re-seeding it from the stored annotation). If the
    /// selection changed while an edit was pending, that edit is committed first.
    pub fn sync_selection(
        &mut self,
        selected: Option<IpAddr>,
        annotations: &mut HashMap<IpAddr, HostAnnotation>,
    ) {
        if self.ip == selected {
            return;
        }
        self.commit(annotations);
        self.ip = selected;
        self.buf = selected
            .and_then(|ip| annotations.get(&ip))
            .and_then(|a| a.alias.clone())
            .unwrap_or_default();
        self.dirty = false;
    }

    /// Record an edit of the buffer: mark dirty and mirror the trimmed value in memory.
    fn edited(&mut self, annotations: &mut HashMap<IpAddr, HostAnnotation>) {
        self.dirty = true;
        if let Some(ip) = self.ip {
            store_alias(annotations, ip, normalize_alias(&self.buf));
        }
    }

    /// Commit a pending edit: store the trimmed alias, normalize the buffer and request a
    /// config write. Returns true if there was something to commit.
    pub fn commit(&mut self, annotations: &mut HashMap<IpAddr, HostAnnotation>) -> bool {
        if !self.dirty {
            return false;
        }
        self.dirty = false;
        let Some(ip) = self.ip else {
            return false;
        };
        let alias = normalize_alias(&self.buf);
        self.buf = alias.clone().unwrap_or_default();
        store_alias(annotations, ip, alias);
        self.persist_pending = true;
        true
    }

    /// Returns true (once) if a committed alias still needs to be written to the config file.
    pub fn take_persist_request(&mut self) -> bool {
        std::mem::take(&mut self.persist_pending)
    }
}

pub fn render_inspector_panel(
    ui: &mut egui::Ui,
    ip: IpAddr,
    snap: &EngineSnapshot,
    annotations: &mut HashMap<IpAddr, HostAnnotation>,
    alias_edit: &mut AliasEditState,
    p: &Palette,
) -> InspectorAction {
    let mut action = InspectorAction::None;
    let Some(host) = snap.hosts.get(&ip) else {
        return InspectorAction::Close;
    };
    let key = ip.to_string();
    let col = p.rtt_color(host.last_rtt_ms, host.status);

    egui::ScrollArea::vertical()
        .auto_shrink([false, false])
        .show(ui, |ui| {
            // Keep a gutter on the right for the floating scroll bar.
            ui.set_max_width((ui.available_width() - INSPECTOR_SCROLL_GUTTER).max(0.0));
            // The panel has a fixed width; size every row from it so nothing grows past the edge.
            let full_w = ui.available_width();
            ui.add_space(2.0);

            // Header identity row
            ui.horizontal(|ui| {
                let (icon_box, _) = ui.allocate_exact_size(Vec2::splat(30.0), Sense::hover());
                ui.painter().rect_filled(
                    icon_box,
                    CornerRadius::same(7),
                    with_alpha(col, if p.dark { 28 } else { 24 }),
                );
                ui.painter().rect_stroke(
                    icon_box,
                    CornerRadius::same(7),
                    Stroke::new(1.0_f32, with_alpha(col, 110)),
                    egui::StrokeKind::Inside,
                );
                paint_device_glyph(ui.painter(), icon_box.shrink(4.0), host.device_kind, col);

                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 1.0;
                    ui.label(
                        egui::RichText::new(&key)
                            .font(mono(14.5))
                            .strong()
                            .color(p.text_primary),
                    );
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        ui.label(
                            egui::RichText::new(host.status.label().to_uppercase())
                                .font(mono(9.5))
                                .color(col),
                        );
                        ui.label(
                            egui::RichText::new(format!("· {}", host.device_kind.label()))
                                .font(sans(10.5))
                                .color(p.text_secondary),
                        );
                    });
                });

                ui.with_layout(egui::Layout::right_to_left(egui::Align::TOP), |ui| {
                    if ui
                        .add(
                            egui::Button::new(egui::RichText::new("×").font(sans(15.0)).color(p.text_secondary))
                                .frame(false),
                        )
                        .on_hover_text("Close Inspector (Esc)")
                        .clicked()
                    {
                        action = InspectorAction::Close;
                    }

                    let pinned = annotations.get(&ip).map(|a| a.pinned).unwrap_or(false);
                    let pin_btn = ui
                        .add(
                            egui::Button::new(
                                egui::RichText::new(if pinned { "★" } else { "☆" })
                                    .font(sans(14.0))
                                    .color(if pinned { p.amber } else { p.text_muted }),
                            )
                            .frame(false),
                        )
                        .on_hover_text("Pin host on Radar & Wafer");
                    if pin_btn.clicked() {
                        let entry = annotations.entry(ip).or_default();
                        entry.pinned = !entry.pinned;
                        action = InspectorAction::AnnotationChanged;
                    }
                });
            });

            ui.add_space(10.0);

            // Inline custom alias input: persistent buffer, written to disk on Enter / focus loss
            alias_edit.sync_selection(Some(ip), annotations);
            let resp = ui.add_sized(
                [ui.available_width(), 26.0],
                egui::TextEdit::singleline(&mut alias_edit.buf)
                    .hint_text("Add custom nickname / alias...")
                    .font(sans(11.5)),
            );
            if resp.changed() {
                alias_edit.edited(annotations);
            }
            if resp.lost_focus() {
                alias_edit.commit(annotations);
            }

            ui.add_space(12.0);

            // Live High-Res RTT Sparkline Card
            egui::Frame::new()
                .fill(p.bg_canvas)
                .stroke(Stroke::new(1.0_f32, p.border))
                .corner_radius(CornerRadius::same(9))
                .inner_margin(egui::Margin::same(10))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            egui::RichText::new("LIVE LATENCY STREAM")
                                .font(mono(9.5))
                                .color(p.text_muted),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if !snap.paused {
                                ui.label(
                                    egui::RichText::new("TURBO 250ms")
                                        .font(mono(9.0))
                                        .color(p.emerald),
                                );
                                let (r, _) = ui.allocate_exact_size(Vec2::splat(8.0), Sense::hover());
                                paint_glow_dot(ui.painter(), r.center(), 2.6, p.emerald, p.dark, 0.9);
                            } else {
                                ui.label(egui::RichText::new("PAUSED").font(mono(9.0)).color(p.amber));
                            }
                        });
                    });

                    ui.add_space(6.0);
                    paint_highres_sparkline(ui, host, col, p);
                });

            ui.add_space(10.0);

            // 2x2 Precision Telemetry Stat Tiles
            let tile_w = row_item_width(full_w, 2, ROW_GAP);
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = ROW_GAP;
                metric_tile(ui, tile_w, "LAST RTT", &format_rtt(host.last_rtt_ms), col, p);
                metric_tile(
                    ui,
                    tile_w,
                    "AVG RTT",
                    &format_rtt(host.avg_rtt_ms),
                    p.text_primary,
                    p,
                );
            });
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = ROW_GAP;
                let minmax = match (host.min_rtt_ms, host.max_rtt_ms) {
                    (Some(lo), Some(hi)) => format!("{} / {}", format_rtt(Some(lo)), format_rtt(Some(hi))),
                    _ => "-- / --".to_string(),
                };
                metric_tile(ui, tile_w, "MIN / MAX", &minmax, p.text_primary, p);
                let loss = host.recent_loss_pct();
                let jit_loss = format!("{:.1}ms · {:.0}%", host.jitter_ms, loss);
                metric_tile(
                    ui,
                    tile_w,
                    "JITTER · LOSS",
                    &jit_loss,
                    if loss > 0.0 { p.crimson } else { p.text_primary },
                    p,
                );
            });

            ui.add_space(12.0);

            // Host Intelligence Card
            egui::Frame::new()
                .fill(p.bg_elevated)
                .stroke(Stroke::new(1.0_f32, p.border))
                .corner_radius(CornerRadius::same(9))
                .inner_margin(egui::Margin::same(10))
                .show(ui, |ui| {
                    ui.set_width(frame_content_width(full_w, CARD_MARGIN));
                    ui.label(
                        egui::RichText::new("HOST INTELLIGENCE")
                            .font(mono(9.5))
                            .color(p.text_muted),
                    );
                    ui.add_space(6.0);

                    info_row(ui, "Group", &host.group_name, p.group_color(host.group_accent), p);
                    info_row(ui, "Probe", host.probe_method.badge(), p.cyan, p);
                    info_row(
                        ui,
                        "Hostname",
                        host.hostname.as_deref().unwrap_or(if host.enriching { "Resolving…" } else { "—" }),
                        p.text_primary,
                        p,
                    );
                    info_row(
                        ui,
                        "MAC",
                        host.mac.as_deref().unwrap_or("—"),
                        p.text_secondary,
                        p,
                    );
                    info_row(
                        ui,
                        "Vendor",
                        host.vendor.as_deref().unwrap_or("—"),
                        p.text_primary,
                        p,
                    );
                    info_row(
                        ui,
                        "Packets",
                        &format!("{} rx / {} tx", host.recv_count, host.sent_count),
                        p.text_secondary,
                        p,
                    );
                });

            ui.add_space(10.0);

            // Signature Services Pills
            egui::Frame::new()
                .fill(p.bg_elevated)
                .stroke(Stroke::new(1.0_f32, p.border))
                .corner_radius(CornerRadius::same(9))
                .inner_margin(egui::Margin::same(10))
                .show(ui, |ui| {
                    ui.set_width(frame_content_width(full_w, CARD_MARGIN));
                    ui.horizontal(|ui| {
                        ui.label(
                            egui::RichText::new("DETECTED SERVICES")
                                .font(mono(9.5))
                                .color(p.text_muted),
                        );
                        if host.enriching {
                            ui.label(egui::RichText::new("scanning…").font(mono(9.0)).color(p.cyan));
                        }
                    });
                    ui.add_space(6.0);
                    if host.open_ports.is_empty() {
                        ui.label(
                            egui::RichText::new(if host.enriched && !snap.service_scan {
                                "Service scan is off (Settings, Ctrl+,)"
                            } else if host.enriched {
                                "No signature ports open"
                            } else {
                                "Pending first echo reply"
                            })
                            .font(sans(11.0))
                            .color(p.text_muted),
                        );
                    } else {
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing = Vec2::new(6.0, 6.0);
                            for &port in &host.open_ports {
                                egui::Frame::new()
                                    .fill(with_alpha(p.cyan, if p.dark { 28 } else { 22 }))
                                    .stroke(Stroke::new(1.0_f32, with_alpha(p.cyan, 110)))
                                    .corner_radius(CornerRadius::same(5))
                                    .inner_margin(egui::Margin::symmetric(7, 3))
                                    .show(ui, |ui| {
                                        ui.label(
                                            egui::RichText::new(format!("{} {}", port, service_name(port)))
                                                .font(mono(10.0))
                                                .color(p.cyan),
                                        );
                                    });
                            }
                        });
                    }
                });

            ui.add_space(12.0);

            // Quick Actions Row
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = ROW_GAP;
                let half = row_item_width(full_w, 2, ROW_GAP);
                if ui
                    .add_sized(
                        [half, 28.0],
                        egui::Button::new(egui::RichText::new("Copy IP").font(sans(11.5)).color(p.text_primary))
                            .fill(p.bg_elevated)
                            .stroke(Stroke::new(1.0_f32, p.border_strong)),
                    )
                    .clicked()
                {
                    ui.ctx().copy_text(key.clone());
                    action = InspectorAction::CopiedToast(format!("Copied {}", key));
                }

                if ui
                    .add_sized(
                        [half, 28.0],
                        egui::Button::new(egui::RichText::new("Copy JSON").font(sans(11.5)).color(p.text_primary))
                            .fill(p.bg_elevated)
                            .stroke(Stroke::new(1.0_f32, p.border_strong)),
                    )
                    .clicked()
                {
                    let j = build_single_host_json(snap, annotations, ip);
                    ui.ctx().copy_text(j);
                    action = InspectorAction::CopiedToast(format!("Copied JSON for {}", key));
                }
            });
        });

    action
}

/// Space kept free right of the inspector content for the floating scroll bar (6 px wide,
/// see `apply_egui_theme`); taken out of the panel's right margin.
pub const INSPECTOR_SCROLL_GUTTER: f32 = 10.0;

/// Horizontal gap between side-by-side tiles and buttons.
const ROW_GAP: f32 = 8.0;
/// Inner margin of the inspector cards (each side).
const CARD_MARGIN: f32 = 10.0;
/// Horizontal inner margin of a metric tile (each side).
const TILE_MARGIN_X: f32 = 9.0;
/// Stroke width of cards and tiles; egui 0.31 counts it in the frame's outer size.
const FRAME_STROKE: f32 = 1.0;

/// Width of each of `n` equal items laid out in a row of `avail` px with `gap` between them,
/// rounded down to whole pixels so the row never exceeds `avail`.
fn row_item_width(avail: f32, n: usize, gap: f32) -> f32 {
    let n = n.max(1);
    ((avail - (n - 1) as f32 * gap) / n as f32).floor().max(0.0)
}

/// Content width of a frame with horizontal inner margin `margin_x` and a `FRAME_STROKE`
/// border whose outer width must be `outer_w`.
fn frame_content_width(outer_w: f32, margin_x: f32) -> f32 {
    (outer_w - 2.0 * (margin_x + FRAME_STROKE)).max(0.0)
}

fn metric_tile(ui: &mut egui::Ui, width: f32, label: &str, value: &str, val_color: Color32, p: &Palette) {
    egui::Frame::new()
        .fill(p.bg_elevated)
        .stroke(Stroke::new(FRAME_STROKE, p.border))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(egui::Margin::symmetric(TILE_MARGIN_X as i8, 7))
        .show(ui, |ui| {
            ui.set_width(frame_content_width(width, TILE_MARGIN_X));
            // The row is horizontal; stack label over value inside the tile.
            ui.vertical(|ui| {
                ui.add(egui::Label::new(egui::RichText::new(label).font(mono(8.8)).color(p.text_muted)).truncate());
                ui.add_space(2.0);
                ui.add(
                    egui::Label::new(egui::RichText::new(value).font(mono(12.5)).strong().color(val_color))
                        .truncate(),
                );
            });
        });
}

fn info_row(ui: &mut egui::Ui, key: &str, val: &str, val_col: Color32, p: &Palette) {
    ui.horizontal(|ui| {
        ui.add_sized(
            [68.0, 17.0],
            egui::Label::new(egui::RichText::new(key).font(sans(11.0)).color(p.text_muted)),
        );
        ui.add(
            egui::Label::new(egui::RichText::new(val).font(mono(11.0)).color(val_col))
                .truncate(),
        );
    });
}

fn paint_highres_sparkline(ui: &mut egui::Ui, host: &HostTelemetry, col: Color32, p: &Palette) {
    let h = 112.0;
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), h), Sense::hover());
    let painter = ui.painter_at(rect);

    let plot = rect.shrink2(Vec2::new(4.0, 10.0));

    // Horizontal reference graticules
    for i in 0..=2 {
        let y = plot.top() + (i as f32 / 2.0) * plot.height();
        painter.line_segment(
            [Pos2::new(plot.left(), y), Pos2::new(plot.right(), y)],
            Stroke::new(1.0_f32, p.graticule),
        );
    }

    if host.history.is_empty() {
        painter.text(
            plot.center(),
            Align2::CENTER_CENTER,
            "Waiting for telemetry samples…",
            sans(11.0),
            p.text_muted,
        );
        return;
    }

    let max_val = host
        .history
        .iter()
        .filter_map(|s| s.rtt_ms)
        .fold(1.0f32, f32::max)
        .max(1.0)
        * 1.2;

    // Max scale label top-right
    painter.text(
        Pos2::new(plot.right() - 2.0, plot.top() - 8.0),
        Align2::RIGHT_TOP,
        format_rtt(Some(max_val)),
        mono(8.5),
        p.text_muted,
    );

    // Average line
    if let Some(avg) = host.avg_rtt_ms {
        let ay = plot.bottom() - (avg / max_val).clamp(0.0, 1.0) * plot.height();
        painter.line_segment(
            [Pos2::new(plot.left(), ay), Pos2::new(plot.right(), ay)],
            Stroke::new(1.0_f32, with_alpha(p.cyan, 80)),
        );
    }

    let n = host.history.len();
    let denom = (n.saturating_sub(1)).max(1) as f32;

    let mut current_seg: Vec<Pos2> = Vec::new();
    let mut point_positions: Vec<(Pos2, Option<f32>)> = Vec::with_capacity(n);

    for (i, sample) in host.history.iter().enumerate() {
        let x = plot.left() + (i as f32 / denom) * plot.width();
        match sample.rtt_ms {
            Some(v) => {
                let y = plot.bottom() - (v / max_val).clamp(0.0, 1.0) * plot.height();
                let pt = Pos2::new(x, y);
                current_seg.push(pt);
                point_positions.push((pt, Some(v)));
            }
            None => {
                paint_curve_segment(&painter, &current_seg, plot.bottom(), col, p.dark);
                current_seg.clear();
                // Packet loss bar on baseline
                painter.line_segment(
                    [Pos2::new(x, plot.bottom()), Pos2::new(x, plot.bottom() - 10.0)],
                    Stroke::new(2.0_f32, p.crimson),
                );
                point_positions.push((Pos2::new(x, plot.bottom()), None));
            }
        }
    }
    paint_curve_segment(&painter, &current_seg, plot.bottom(), col, p.dark);

    // Live head glowing dot
    if let Some(&(last_pt, Some(_))) = point_positions.last() {
        paint_glow_dot(&painter, last_pt, 3.0, col, p.dark, 1.1);
    }

    // Hover scrub crosshair
    if let Some(hp) = resp.hover_pos() {
        if plot.contains(hp) && !point_positions.is_empty() {
            let t = ((hp.x - plot.left()) / plot.width()).clamp(0.0, 1.0);
            let idx = ((t * denom).round() as usize).min(point_positions.len() - 1);
            let (pt, val) = point_positions[idx];
            painter.line_segment(
                [Pos2::new(pt.x, plot.top()), Pos2::new(pt.x, plot.bottom())],
                Stroke::new(1.0_f32, with_alpha(p.text_secondary, 110)),
            );
            let lbl = match val {
                Some(v) => format_rtt(Some(v)),
                None => "LOSS".to_string(),
            };
            painter.circle_filled(pt, 3.2, if val.is_some() { p.text_primary } else { p.crimson });
            let align = if pt.x > plot.center().x {
                Align2::RIGHT_TOP
            } else {
                Align2::LEFT_TOP
            };
            painter.text(
                Pos2::new(pt.x + if pt.x > plot.center().x { -6.0 } else { 6.0 }, plot.top() + 2.0),
                align,
                lbl,
                mono(10.0),
                if val.is_some() { p.text_primary } else { p.crimson },
            );
        }
    }
}

fn paint_curve_segment(painter: &egui::Painter, pts: &[Pos2], baseline_y: f32, col: Color32, dark: bool) {
    if pts.len() < 2 {
        if let Some(&p0) = pts.first() {
            painter.circle_filled(p0, 2.0, col);
        }
        return;
    }
    // Translucent area quads beneath curve
    let fill = with_alpha(col, if dark { 32 } else { 26 });
    for w in pts.windows(2) {
        let a = w[0];
        let b = w[1];
        let poly = vec![
            a,
            b,
            Pos2::new(b.x, baseline_y),
            Pos2::new(a.x, baseline_y),
        ];
        painter.add(egui::Shape::convex_polygon(poly, fill, Stroke::NONE));
    }
    painter.add(egui::Shape::line(pts.to_vec(), Stroke::new(1.75_f32, col)));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn row_items_fill_without_overflow() {
        for avail in [0.0, 50.0, 287.0, 288.0, 289.5, 400.0] {
            for n in 1..=4 {
                let w = row_item_width(avail, n, ROW_GAP);
                assert!(w >= 0.0);
                let total = n as f32 * w + (n - 1) as f32 * ROW_GAP;
                if avail >= (n - 1) as f32 * ROW_GAP {
                    assert!(total <= avail, "avail={avail} n={n}");
                    assert!(avail - total < n as f32, "avail={avail} n={n}: slack too big");
                }
            }
        }
        assert_eq!(row_item_width(288.0, 2, 8.0), 140.0);
        assert_eq!(row_item_width(100.0, 0, 8.0), 100.0);
    }

    #[test]
    fn frame_content_plus_chrome_is_outer_width() {
        let outer = row_item_width(288.0, 2, ROW_GAP);
        let content = frame_content_width(outer, TILE_MARGIN_X);
        assert_eq!(content + 2.0 * TILE_MARGIN_X + 2.0 * FRAME_STROKE, outer);
        assert_eq!(frame_content_width(288.0, CARD_MARGIN), 266.0);
        assert_eq!(frame_content_width(5.0, CARD_MARGIN), 0.0);
    }

    #[test]
    fn normalize_alias_trims_and_empties_to_none() {
        assert_eq!(normalize_alias("  "), None);
        assert_eq!(normalize_alias(""), None);
        assert_eq!(normalize_alias(" core switch "), Some("core switch".to_string()));
    }

    #[test]
    fn alias_buffer_keeps_spaces_until_commit() {
        let mut ann = HashMap::new();
        let mut st = AliasEditState::default();
        st.sync_selection(Some(ip("10.0.0.1")), &mut ann);
        st.buf = "core ".to_string();
        st.edited(&mut ann);
        // Buffer keeps the trailing space; in-memory value is trimmed; nothing persisted yet.
        assert_eq!(st.buf, "core ");
        assert_eq!(ann[&ip("10.0.0.1")].alias.as_deref(), Some("core"));
        assert!(!st.take_persist_request());
        st.buf = "core switch ".to_string();
        st.edited(&mut ann);
        assert!(st.commit(&mut ann));
        assert_eq!(st.buf, "core switch");
        assert_eq!(ann[&ip("10.0.0.1")].alias.as_deref(), Some("core switch"));
        assert!(st.take_persist_request());
        assert!(!st.take_persist_request());
        // Committing again without edits does nothing.
        assert!(!st.commit(&mut ann));
    }

    #[test]
    fn alias_selection_change_commits_pending_edit_and_reseeds() {
        let mut ann = HashMap::new();
        ann.insert(
            ip("10.0.0.2"),
            HostAnnotation {
                alias: Some("printer".into()),
                pinned: true,
            },
        );
        let mut st = AliasEditState::default();
        st.sync_selection(Some(ip("10.0.0.1")), &mut ann);
        assert_eq!(st.buf, "");
        st.buf = "nas box  ".to_string();
        st.edited(&mut ann);
        st.sync_selection(Some(ip("10.0.0.2")), &mut ann);
        assert_eq!(ann[&ip("10.0.0.1")].alias.as_deref(), Some("nas box"));
        assert!(st.take_persist_request());
        assert_eq!(st.buf, "printer");
        // Clearing the alias keeps the pin and stores None; closing the inspector commits.
        st.buf = "   ".to_string();
        st.edited(&mut ann);
        st.sync_selection(None, &mut ann);
        assert_eq!(ann[&ip("10.0.0.2")].alias, None);
        assert!(ann[&ip("10.0.0.2")].pinned);
        assert!(st.take_persist_request());
    }

    #[test]
    fn alias_empty_edit_does_not_create_entry() {
        let mut ann = HashMap::new();
        let mut st = AliasEditState::default();
        st.sync_selection(Some(ip("10.0.0.3")), &mut ann);
        st.buf = " ".to_string();
        st.edited(&mut ann);
        st.commit(&mut ann);
        assert!(ann.is_empty());
    }
}
