use crate::model::{DeviceKind, GroupAccent, HostStatus, ThemeMode};
use eframe::egui::{self, Color32, CornerRadius, FontFamily, FontId, Painter, Pos2, Rect, Stroke, Vec2};

#[derive(Debug, Clone, Copy)]
pub struct Palette {
    pub dark: bool,
    pub bg_canvas: Color32,
    pub bg_panel: Color32,
    pub bg_elevated: Color32,
    pub bg_hover: Color32,
    pub border: Color32,
    pub border_strong: Color32,
    pub text_primary: Color32,
    pub text_secondary: Color32,
    pub text_muted: Color32,
    pub cell_idle: Color32,
    pub cell_masked: Color32,
    pub graticule: Color32,
    pub emerald: Color32,
    pub cyan: Color32,
    pub amber: Color32,
    pub crimson: Color32,
    pub accent: Color32,
}

impl Palette {
    pub fn for_mode(mode: ThemeMode) -> Self {
        match mode {
            ThemeMode::Obsidian => Self {
                dark: true,
                bg_canvas: Color32::from_rgb(8, 10, 15),
                bg_panel: Color32::from_rgb(13, 17, 25),
                bg_elevated: Color32::from_rgb(20, 26, 38),
                bg_hover: Color32::from_rgb(28, 36, 52),
                border: Color32::from_rgb(30, 39, 56),
                border_strong: Color32::from_rgb(49, 63, 89),
                text_primary: Color32::from_rgb(237, 242, 247),
                text_secondary: Color32::from_rgb(142, 157, 184),
                text_muted: Color32::from_rgb(86, 101, 128),
                cell_idle: Color32::from_rgb(19, 25, 37),
                cell_masked: Color32::from_rgb(11, 14, 21),
                graticule: Color32::from_rgba_unmultiplied(110, 140, 185, 34),
                emerald: Color32::from_rgb(16, 185, 129),
                cyan: Color32::from_rgb(6, 182, 212),
                amber: Color32::from_rgb(245, 158, 11),
                crimson: Color32::from_rgb(244, 63, 94),
                accent: Color32::from_rgb(56, 189, 248),
            },
            ThemeMode::Daylight => Self {
                dark: false,
                bg_canvas: Color32::from_rgb(244, 246, 250),
                bg_panel: Color32::from_rgb(255, 255, 255),
                bg_elevated: Color32::from_rgb(236, 240, 246),
                bg_hover: Color32::from_rgb(225, 232, 242),
                border: Color32::from_rgb(211, 219, 231),
                border_strong: Color32::from_rgb(174, 188, 208),
                text_primary: Color32::from_rgb(15, 23, 42),
                text_secondary: Color32::from_rgb(71, 85, 105),
                text_muted: Color32::from_rgb(138, 152, 173),
                cell_idle: Color32::from_rgb(225, 231, 240),
                cell_masked: Color32::from_rgb(238, 241, 247),
                graticule: Color32::from_rgba_unmultiplied(71, 85, 105, 42),
                emerald: Color32::from_rgb(5, 150, 105),
                cyan: Color32::from_rgb(8, 145, 178),
                amber: Color32::from_rgb(217, 119, 6),
                crimson: Color32::from_rgb(220, 38, 38),
                accent: Color32::from_rgb(2, 132, 199),
            },
        }
    }

    pub fn rtt_color(&self, rtt_ms: Option<f32>, status: HostStatus) -> Color32 {
        match status {
            HostStatus::Down => self.crimson,
            HostStatus::Unknown => self.text_muted,
            HostStatus::Degraded => {
                if let Some(rtt) = rtt_ms {
                    if rtt >= 140.0 {
                        self.crimson
                    } else {
                        self.amber
                    }
                } else {
                    self.amber
                }
            }
            HostStatus::Alive => {
                let rtt = rtt_ms.unwrap_or(1.0);
                if rtt < 5.0 {
                    let t = (rtt / 5.0).clamp(0.0, 1.0);
                    lerp_color(self.emerald, self.cyan, t * 0.35)
                } else if rtt < 25.0 {
                    let t = ((rtt - 5.0) / 20.0).clamp(0.0, 1.0);
                    lerp_color(self.cyan, self.amber, t * 0.28)
                } else if rtt < 100.0 {
                    let t = ((rtt - 25.0) / 75.0).clamp(0.0, 1.0);
                    lerp_color(self.amber, self.crimson, t * 0.45)
                } else {
                    self.crimson
                }
            }
        }
    }

    pub fn group_color(&self, accent: GroupAccent) -> Color32 {
        let [r, g, b] = accent.rgb();
        if self.dark {
            Color32::from_rgb(r, g, b)
        } else {
            // Slightly deeper saturation for crisp contrast on Daylight canvas
            Color32::from_rgb(
                (r as f32 * 0.82) as u8,
                (g as f32 * 0.82) as u8,
                (b as f32 * 0.82) as u8,
            )
        }
    }
}

pub fn apply_egui_theme(ctx: &egui::Context, p: &Palette) {
    let mut visuals = if p.dark {
        egui::Visuals::dark()
    } else {
        egui::Visuals::light()
    };

    visuals.panel_fill = p.bg_panel;
    visuals.window_fill = p.bg_panel;
    visuals.extreme_bg_color = p.bg_canvas;
    visuals.faint_bg_color = p.bg_elevated;
    visuals.window_stroke = Stroke::new(1.0_f32, p.border_strong);
    visuals.window_corner_radius = CornerRadius::same(10);
    visuals.menu_corner_radius = CornerRadius::same(8);

    visuals.widgets.noninteractive.bg_fill = p.bg_panel;
    visuals.widgets.noninteractive.weak_bg_fill = p.bg_elevated;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, p.border);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, p.text_primary);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(6);

    visuals.widgets.inactive.bg_fill = p.bg_elevated;
    visuals.widgets.inactive.weak_bg_fill = p.bg_elevated;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, p.border);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, p.text_primary);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(6);

    visuals.widgets.hovered.bg_fill = p.bg_hover;
    visuals.widgets.hovered.weak_bg_fill = p.bg_hover;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, p.border_strong);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, p.text_primary);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(6);

    visuals.widgets.active.bg_fill = p.bg_hover;
    visuals.widgets.active.weak_bg_fill = p.bg_hover;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, p.accent);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, p.text_primary);
    visuals.widgets.active.corner_radius = CornerRadius::same(6);

    visuals.selection.bg_fill = with_alpha(p.accent, if p.dark { 58 } else { 44 });
    visuals.selection.stroke = Stroke::new(1.0_f32, p.accent);

    ctx.set_visuals(visuals);

    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = Vec2::new(8.0, 6.0);
    style.spacing.button_padding = Vec2::new(9.0, 5.0);
    style.spacing.scroll.bar_width = 6.0;
    style.spacing.scroll.floating = true;
    ctx.set_style(style);
}

pub fn mono(size: f32) -> FontId {
    FontId::new(size, FontFamily::Monospace)
}

pub fn sans(size: f32) -> FontId {
    FontId::new(size, FontFamily::Proportional)
}

pub fn with_alpha(c: Color32, alpha: u8) -> Color32 {
    Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), alpha)
}

pub fn lerp_color(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let inv = 1.0 - t;
    Color32::from_rgba_unmultiplied(
        (a.r() as f32 * inv + b.r() as f32 * t) as u8,
        (a.g() as f32 * inv + b.g() as f32 * t) as u8,
        (a.b() as f32 * inv + b.b() as f32 * t) as u8,
        (a.a() as f32 * inv + b.a() as f32 * t) as u8,
    )
}

pub fn format_rtt(rtt: Option<f32>) -> String {
    match rtt {
        Some(v) if v < 1.0 => format!("{:.2}ms", v),
        Some(v) if v < 10.0 => format!("{:.1}ms", v),
        Some(v) if v < 100.0 => format!("{:.1}ms", v),
        Some(v) => format!("{:.0}ms", v),
        None => "--".to_string(),
    }
}

/// Lays `text` out on a single line, cut with "…" so it is at most `max_w` points wide.
pub fn elided_galley(
    painter: &Painter,
    text: impl Into<String>,
    font: FontId,
    color: Color32,
    max_w: f32,
) -> std::sync::Arc<egui::Galley> {
    let mut job = egui::text::LayoutJob::single_section(text.into(), egui::TextFormat::simple(font, color));
    job.wrap = egui::text::TextWrapping::truncate_at_width(max_w.max(1.0));
    painter.layout_job(job)
}

/// Paints `text` anchored at `pos` like `Painter::text`, but never wider than `max_w`
/// (cut with "…"). Returns the painted rect.
pub fn paint_elided(
    painter: &Painter,
    pos: Pos2,
    align: egui::Align2,
    text: impl Into<String>,
    font: FontId,
    color: Color32,
    max_w: f32,
) -> Rect {
    let galley = elided_galley(painter, text, font, color, max_w);
    let rect = align.anchor_size(pos, galley.size());
    painter.galley(rect.min, galley, color);
    rect
}

/// Subtle multi-pass bioluminescent glow for Obsidian mode or crisp focus halo for Daylight.
pub fn paint_glow_dot(painter: &Painter, center: Pos2, radius: f32, color: Color32, dark: bool, intensity: f32) {
    let intensity = intensity.clamp(0.0, 1.5);
    if dark {
        painter.circle_filled(center, radius * 2.8, with_alpha(color, (20.0 * intensity) as u8));
        painter.circle_filled(center, radius * 1.8, with_alpha(color, (48.0 * intensity) as u8));
    } else {
        painter.circle_filled(center, radius * 1.75, with_alpha(color, (34.0 * intensity) as u8));
    }
    painter.circle_filled(center, radius, color);
    if dark {
        painter.circle_filled(center, radius * 0.42, with_alpha(Color32::WHITE, (175.0 * intensity.min(1.0)) as u8));
    }
}

/// Custom vector Sling orbital logo mark — razor sharp at any DPI.
pub fn paint_sling_mark(painter: &Painter, center: Pos2, radius: f32, p: &Palette) {
    let r = radius;
    painter.circle_stroke(center, r, Stroke::new(1.3_f32, with_alpha(p.cyan, 180)));
    painter.circle_stroke(center, r * 0.56, Stroke::new(1.0_f32, with_alpha(p.emerald, 140)));
    // Slingshot orbital tangent arc dot, parked at the upper right
    let a = -std::f32::consts::FRAC_PI_4;
    let orbit = Pos2::new(center.x + a.cos() * r, center.y + a.sin() * r);
    paint_glow_dot(painter, orbit, r * 0.22, p.emerald, p.dark, 1.0);
    painter.circle_filled(center, r * 0.22, p.cyan);
}

/// Crisp custom GPU-rendered geometric device glyph (zero OS emoji inconsistency).
pub fn paint_device_glyph(painter: &Painter, rect: Rect, kind: DeviceKind, color: Color32) {
    let c = rect.center();
    let s = rect.width().min(rect.height()) * 0.42;
    let stroke = Stroke::new(1.4_f32, color);

    match kind {
        DeviceKind::Router => {
            // Router chassis + dual signal arcs
            let box_r = Rect::from_center_size(Pos2::new(c.x, c.y + s * 0.32), Vec2::new(s * 1.7, s * 0.65));
            painter.rect_stroke(box_r, CornerRadius::same(2), stroke, egui::StrokeKind::Inside);
            painter.line_segment([Pos2::new(c.x - s * 0.45, box_r.top()), Pos2::new(c.x - s * 0.55, c.y - s * 0.55)], stroke);
            painter.line_segment([Pos2::new(c.x + s * 0.45, box_r.top()), Pos2::new(c.x + s * 0.55, c.y - s * 0.55)], stroke);
            painter.circle_filled(Pos2::new(c.x - s * 0.45, box_r.center().y), 1.3, color);
            painter.circle_filled(Pos2::new(c.x, box_r.center().y), 1.3, color);
        }
        DeviceKind::Server => {
            // 3 stacked rack blades
            for i in [-1.0f32, 0.0, 1.0] {
                let r = Rect::from_center_size(Pos2::new(c.x, c.y + i * s * 0.58), Vec2::new(s * 1.6, s * 0.42));
                painter.rect_stroke(r, CornerRadius::same(1), stroke, egui::StrokeKind::Inside);
                painter.circle_filled(Pos2::new(r.left() + 3.2, r.center().y), 1.1, color);
            }
        }
        DeviceKind::Windows => {
            // Minimalist 2x2 quad panes
            let gap = s * 0.14;
            let cell = s * 0.65;
            for dx in [-1.0f32, 1.0] {
                for dy in [-1.0f32, 1.0] {
                    let center = Pos2::new(c.x + dx * (cell * 0.5 + gap), c.y + dy * (cell * 0.5 + gap));
                    painter.rect_stroke(
                        Rect::from_center_size(center, Vec2::splat(cell)),
                        CornerRadius::same(1),
                        stroke,
                        egui::StrokeKind::Inside,
                    );
                }
            }
        }
        DeviceKind::Web => {
            // Minimalist globe meridian
            painter.circle_stroke(c, s * 0.85, stroke);
            painter.line_segment([Pos2::new(c.x - s * 0.85, c.y), Pos2::new(c.x + s * 0.85, c.y)], stroke);
            painter.line_segment([Pos2::new(c.x, c.y - s * 0.85), Pos2::new(c.x, c.y + s * 0.85)], stroke);
        }
        DeviceKind::Nas => {
            // Vertical dual drive bays
            let outer = Rect::from_center_size(c, Vec2::new(s * 1.5, s * 1.6));
            painter.rect_stroke(outer, CornerRadius::same(2), stroke, egui::StrokeKind::Inside);
            painter.line_segment([Pos2::new(c.x, outer.top() + 2.0), Pos2::new(c.x, outer.bottom() - 2.0)], stroke);
            painter.circle_filled(Pos2::new(c.x - s * 0.35, outer.bottom() - 4.0), 1.3, color);
            painter.circle_filled(Pos2::new(c.x + s * 0.35, outer.bottom() - 4.0), 1.3, color);
        }
        DeviceKind::Printer => {
            let body = Rect::from_center_size(c, Vec2::new(s * 1.7, s * 0.8));
            painter.rect_stroke(body, CornerRadius::same(2), stroke, egui::StrokeKind::Inside);
            let top_paper = Rect::from_min_max(
                Pos2::new(c.x - s * 0.5, c.y - s * 0.85),
                Pos2::new(c.x + s * 0.5, body.top()),
            );
            painter.rect_stroke(top_paper, CornerRadius::ZERO, stroke, egui::StrokeKind::Inside);
            let bot_paper = Rect::from_min_max(
                Pos2::new(c.x - s * 0.45, body.bottom()),
                Pos2::new(c.x + s * 0.45, c.y + s * 0.88),
            );
            painter.rect_stroke(bot_paper, CornerRadius::ZERO, stroke, egui::StrokeKind::Inside);
        }
        DeviceKind::Media => {
            // Optical camera aperture
            painter.circle_stroke(c, s * 0.85, stroke);
            painter.circle_stroke(c, s * 0.36, stroke);
            painter.circle_filled(c, 1.3, color);
        }
        DeviceKind::Beacon => {
            // Concentric WAN beacon rings
            painter.circle_stroke(c, s * 0.88, Stroke::new(1.1_f32, with_alpha(color, 130)));
            painter.circle_stroke(c, s * 0.52, stroke);
            painter.circle_filled(c, s * 0.22, color);
        }
        DeviceKind::Unknown => {
            // Precision diamond node
            let pts = vec![
                Pos2::new(c.x, c.y - s * 0.82),
                Pos2::new(c.x + s * 0.82, c.y),
                Pos2::new(c.x, c.y + s * 0.82),
                Pos2::new(c.x - s * 0.82, c.y),
            ];
            painter.add(egui::Shape::closed_line(pts, stroke));
            painter.circle_filled(c, 1.5, color);
        }
    }
}
