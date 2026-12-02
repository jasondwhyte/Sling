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
    AnnotationChanged,
    CopiedToast(String),
}

pub fn render_inspector_panel(
    ui: &mut egui::Ui,
    ip: IpAddr,
    snap: &EngineSnapshot,
    annotations: &mut HashMap<String, HostAnnotation>,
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

                    let pinned = annotations.get(&key).map(|a| a.pinned).unwrap_or(false);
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
                        let entry = annotations.entry(key.clone()).or_default();
                        entry.pinned = !entry.pinned;
                        action = InspectorAction::AnnotationChanged;
                    }
                });
            });

            ui.add_space(10.0);

            // Inline custom alias input
            let mut alias_buf = annotations
                .get(&key)
                .and_then(|a| a.alias.clone())
                .unwrap_or_default();
            let resp = ui.add_sized(
                [ui.available_width(), 26.0],
                egui::TextEdit::singleline(&mut alias_buf)
                    .hint_text("Add custom nickname / alias...")
                    .font(sans(11.5)),
            );
            if resp.changed() {
                let entry = annotations.entry(key.clone()).or_default();
                let trimmed = alias_buf.trim().to_string();
                entry.alias = if trimmed.is_empty() { None } else { Some(trimmed) };
                action = InspectorAction::AnnotationChanged;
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
            let tile_w = (ui.available_width() - 8.0) * 0.5;
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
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
                ui.spacing_mut().item_spacing.x = 8.0;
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
                            egui::RichText::new(if host.enriched {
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
                let half = (ui.available_width() - 8.0) * 0.5;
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

fn metric_tile(ui: &mut egui::Ui, width: f32, label: &str, value: &str, val_color: Color32, p: &Palette) {
    egui::Frame::new()
        .fill(p.bg_elevated)
        .stroke(Stroke::new(1.0_f32, p.border))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(egui::Margin::symmetric(9, 7))
        .show(ui, |ui| {
            ui.set_width((width - 20.0).max(80.0));
            ui.label(egui::RichText::new(label).font(mono(8.8)).color(p.text_muted));
            ui.add_space(2.0);
            ui.label(egui::RichText::new(value).font(mono(12.5)).strong().color(val_color));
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
