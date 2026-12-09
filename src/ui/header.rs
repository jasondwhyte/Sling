use crate::model::{AppConfig, EngineSnapshot, LensMode, ThemeMode};
use crate::ui::theme::{format_rtt, mono, paint_sling_mark, sans, with_alpha, Palette};
use crate::ui::updates::UpdateBadge;
use eframe::egui::{self, CornerRadius, Sense, Stroke, Vec2};

pub enum HeaderAction {
    None,
    SelectProfile(String),
    OpenProfileModal,
    TriggerSweep,
    TogglePause,
    SetLens(LensMode),
    ToggleTheme,
    OpenSettings,
    OpenUpdates,
    ExportJsonFile,
    ExportCsvFile,
    CopyJson,
    CopyCsv,
}

#[allow(clippy::too_many_arguments)]
pub fn render_top_header(
    ctx: &egui::Context,
    cfg: &AppConfig,
    snap: &EngineSnapshot,
    filter_text: &mut String,
    focus_filter: &mut bool,
    match_count: Option<usize>,
    update_badge: Option<&UpdateBadge>,
    p: &Palette,
) -> HeaderAction {
    let mut action = HeaderAction::None;

    egui::TopBottomPanel::top("sling_header")
        .exact_height(48.0)
        .frame(
            egui::Frame::new()
                .fill(p.bg_panel)
                .stroke(Stroke::new(1.0_f32, p.border))
                .inner_margin(egui::Margin::symmetric(14, 0)),
        )
        .show(ctx, |ui| {
            ui.horizontal_centered(|ui| {
                ui.spacing_mut().item_spacing.x = 10.0;
                // One height for every control in the bar, so boxes and text share a centre line.
                ui.spacing_mut().interact_size.y = CTRL_H;
                let layout = HeaderLayout::for_width(ui.available_width());

                // 1. Sling Logo Mark + Wordmark (the wordmark gives way on narrow windows)
                let (mark_rect, _) = ui.allocate_exact_size(Vec2::splat(22.0), Sense::hover());
                paint_sling_mark(ui.painter(), mark_rect.center(), 9.0, p);
                if layout.wordmark {
                    ui.label(
                        egui::RichText::new("SLING")
                            .font(mono(14.0))
                            .strong()
                            .color(p.text_primary),
                    );
                }

                vertical_divider(ui, p);

                // 2. Profile Selector + Edit button
                let active_name = cfg
                    .profiles
                    .iter()
                    .find(|pr| pr.id == cfg.active_profile_id)
                    .map(|pr| pr.name.as_str())
                    .unwrap_or("Profile");

                // ComboBox truncates against the available width, so give it exactly its slot.
                ui.allocate_ui(Vec2::new(layout.combo_w, CTRL_H), |ui| {
                    egui::ComboBox::from_id_salt("sling_profile_combo")
                        .selected_text(egui::RichText::new(active_name).font(sans(12.0)).color(p.text_primary))
                        .width(layout.combo_w)
                        .truncate()
                        .show_ui(ui, |ui| {
                            for prof in &cfg.profiles {
                                let selected = prof.id == cfg.active_profile_id;
                                if ui
                                    .selectable_label(
                                        selected,
                                        egui::RichText::new(&prof.name).font(sans(12.0)),
                                    )
                                    .clicked()
                                    && !selected
                                {
                                    action = HeaderAction::SelectProfile(prof.id.clone());
                                }
                            }
                            ui.separator();
                            if ui.button("+ Manage Profiles & CIDRs…").clicked() {
                                action = HeaderAction::OpenProfileModal;
                            }
                        });
                });

                if ui
                    .add(
                        bar_button(egui::RichText::new("Edit").font(sans(BAR_FONT)).color(p.text_secondary))
                            .fill(p.bg_elevated)
                            .stroke(Stroke::new(1.0_f32, p.border)),
                    )
                    .on_hover_text("Edit profiles, CIDR groups, and bulk paste targets")
                    .clicked()
                {
                    action = HeaderAction::OpenProfileModal;
                }
                if ui
                    .add(
                        bar_button(
                            egui::RichText::new("⚙")
                                .font(sans(13.0))
                                .color(p.text_secondary),
                        )
                        .fill(p.bg_elevated)
                        .stroke(Stroke::new(1.0_f32, p.border)),
                    )
                    .on_hover_text("Settings: probing, timing and updates")
                    .clicked()
                {
                    action = HeaderAction::OpenSettings;
                }
                if let Some(badge) = update_badge {
                    if ui
                        .add(
                            bar_button(
                                egui::RichText::new(&badge.label).font(sans(BAR_FONT)).color(badge.color),
                            )
                            .fill(with_alpha(badge.color, if p.dark { 24 } else { 20 }))
                            .stroke(Stroke::new(1.0_f32, with_alpha(badge.color, 95))),
                        )
                        .on_hover_text(&badge.hover)
                        .clicked()
                    {
                        action = HeaderAction::OpenUpdates;
                    }
                }

                // 3. Ctrl+K Smart Filter Bar: takes whatever the right-hand controls leave free
                // (their widths are measured on the previous frame), so it never runs under them.
                let right_w_id = egui::Id::new("sling_header_right_w");
                let extras_w_id = egui::Id::new("sling_header_filter_extras_w");
                let (right_w, extras_w) = ui.data(|d| {
                    (
                        d.get_temp::<f32>(right_w_id).unwrap_or(FALLBACK_RIGHT_W),
                        d.get_temp::<f32>(extras_w_id).unwrap_or(FALLBACK_EXTRAS_W),
                    )
                });
                let spacing = ui.spacing().item_spacing.x;
                let extras_w = if filter_text.is_empty() { 0.0 } else { extras_w };
                let filter_w = filter_box_width(ui.available_width(), right_w, extras_w, spacing);
                let te_id = egui::Id::new("sling_filter_input");
                let resp = ui.add_sized(
                    [filter_w, CTRL_H],
                    egui::TextEdit::singleline(filter_text)
                        .id(te_id)
                        .hint_text(filter_hint(filter_w))
                        .font(mono(11.0))
                        .vertical_align(egui::Align::Center),
                );
                if *focus_filter {
                    resp.request_focus();
                    *focus_filter = false;
                }

                let extras_start = ui.min_rect().right();
                if !filter_text.is_empty() {
                    if let Some(cnt) = match_count {
                        ui.label(egui::RichText::new(format!("{}", cnt)).font(mono(10.5)).color(p.cyan));
                    }
                    if ui
                        .add(egui::Button::new(egui::RichText::new("×").font(sans(12.0))).frame(false))
                        .on_hover_text("Clear filter")
                        .clicked()
                    {
                        filter_text.clear();
                    }
                    let used = ui.min_rect().right() - extras_start;
                    ui.data_mut(|d| d.insert_temp(extras_w_id, used));
                }

                // 4. Right-aligned Lens Switcher & Pulse Controls
                let right = ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;

                    // Theme toggle
                    let theme_lbl = match cfg.theme {
                        ThemeMode::Obsidian => "Light",
                        ThemeMode::Daylight => "Dark",
                    };
                    if ui
                        .add(
                            bar_button(egui::RichText::new(theme_lbl).font(sans(BAR_FONT)).color(p.text_secondary))
                                .fill(p.bg_elevated)
                                .stroke(Stroke::new(1.0_f32, p.border)),
                        )
                        .on_hover_text("Toggle Obsidian / Daylight Theme (T)")
                        .clicked()
                    {
                        action = HeaderAction::ToggleTheme;
                    }

                    // Export menu
                    egui::menu::menu_custom_button(
                        ui,
                        bar_button(egui::RichText::new("Export").font(sans(BAR_FONT)).color(p.text_secondary))
                            .fill(p.bg_elevated)
                            .stroke(Stroke::new(1.0_f32, p.border)),
                        |ui| {
                            ui.set_min_width(148.0);
                            if ui.button("Save JSON Snapshot").clicked() {
                                action = HeaderAction::ExportJsonFile;
                                ui.close_menu();
                            }
                            if ui.button("Save CSV Snapshot").clicked() {
                                action = HeaderAction::ExportCsvFile;
                                ui.close_menu();
                            }
                            ui.separator();
                            if ui.button("Copy JSON to Clipboard").clicked() {
                                action = HeaderAction::CopyJson;
                                ui.close_menu();
                            }
                            if ui.button("Copy CSV to Clipboard").clicked() {
                                action = HeaderAction::CopyCsv;
                                ui.close_menu();
                            }
                        },
                    );

                        // Live / Pause button
                        let pause_col = if snap.paused { p.amber } else { p.emerald };
                        let pause_txt = if snap.paused { "Paused" } else { "Live" };
                        if ui
                            .add(
                                bar_button(status_label(pause_txt, pause_col))
                                .fill(with_alpha(pause_col, if p.dark { 24 } else { 20 }))
                                .stroke(Stroke::new(1.0_f32, with_alpha(pause_col, 95))),
                            )
                            .on_hover_text("Pause / Resume Smart Pulse (Space)")
                            .clicked()
                        {
                            action = HeaderAction::TogglePause;
                        }

                        // Sweep Now button with live progress indicator
                        let sweep_txt = if snap.sweep_in_progress {
                            format!("Sweep {:2.0}%", snap.sweep_progress * 100.0)
                        } else {
                            "Sweep".to_string()
                        };
                        if ui
                            .add(
                                bar_button(
                                    egui::RichText::new(sweep_txt).font(sans(BAR_FONT)).color(
                                        if snap.sweep_in_progress {
                                            p.cyan
                                        } else {
                                            p.text_primary
                                        },
                                    ),
                                )
                                .fill(p.bg_elevated)
                                .stroke(Stroke::new(
                                    1.0_f32,
                                    if snap.sweep_in_progress {
                                        p.cyan
                                    } else {
                                        p.border_strong
                                    },
                                )),
                            )
                            .on_hover_text("Trigger full CIDR discovery sweep (S)")
                            .clicked()
                        {
                            action = HeaderAction::TriggerSweep;
                        }

                    vertical_divider(ui, p);

                        // Segmented Lens Switcher (rendered right-to-left so order reads Split | Radar | Wafers | Table)
                        egui::Frame::new()
                            .fill(p.bg_canvas)
                            .stroke(Stroke::new(1.0_f32, p.border))
                            .corner_radius(CornerRadius::same(7))
                            .inner_margin(egui::Margin::same(2))
                            .show(ui, |ui| {
                                // The frame adds 2 px margin + 1 px stroke on each side. Set the
                                // row height before the row is laid out, or it stays CTRL_H.
                                let seg_h = CTRL_H - 6.0;
                                ui.spacing_mut().interact_size.y = seg_h;
                                ui.spacing_mut().button_padding.y = 1.0;
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 2.0;
                                    for (mode, label, hint) in [
                                        (LensMode::Table, "Table", "Table Lens (4)"),
                                        (LensMode::Wafers, "Wafers", "16x16 Subnet Wafers (3)"),
                                        (LensMode::Radar, "Radar", "Orbital Latency Radar (2)"),
                                        (LensMode::Split, "Split", "Split Radar + Wafers (1)"),
                                    ] {
                                        let active = cfg.lens == mode;
                                        let btn = ui
                                            .add(
                                                egui::Button::new(
                                                    egui::RichText::new(label)
                                                        .font(sans(BAR_FONT))
                                                        .color(if active {
                                                            p.text_primary
                                                        } else {
                                                            p.text_secondary
                                                        }),
                                                )
                                                .fill(if active {
                                                    p.bg_elevated
                                                } else {
                                                    egui::Color32::TRANSPARENT
                                                })
                                                .stroke(if active {
                                                    Stroke::new(1.0_f32, p.border_strong)
                                                } else {
                                                    Stroke::NONE
                                                })
                                                .min_size(Vec2::new(0.0, seg_h))
                                                .corner_radius(CornerRadius::same(5)),
                                            )
                                            .on_hover_text(hint);
                                        if btn.clicked() && !active {
                                            action = HeaderAction::SetLens(mode);
                                        }
                                    }
                                });
                            });
                        ui.min_rect().width()
                    });
                ui.data_mut(|d| d.insert_temp(right_w_id, right.inner));
            });
        });

    action
}

/// Height of every control in the top bar.
const CTRL_H: f32 = 28.0;
/// Label size shared by the top bar's buttons.
const BAR_FONT: f32 = 11.0;

/// A top-bar button: full control height, so it lines up with the picker and the filter box.
fn bar_button<'a>(text: impl Into<egui::WidgetText>) -> egui::Button<'a> {
    egui::Button::new(text).min_size(Vec2::new(0.0, CTRL_H))
}

/// "● Live" style label. The dot comes from the mono font (the UI font has no such glyph)
/// and is centred on the text beside it.
fn status_label(text: &str, color: egui::Color32) -> egui::text::LayoutJob {
    let mut job = egui::text::LayoutJob::default();
    let fmt = |font| egui::TextFormat {
        font_id: font,
        color,
        valign: egui::Align::Center,
        ..Default::default()
    };
    job.append("●", 0.0, fmt(mono(9.0)));
    job.append(text, 6.0, fmt(sans(BAR_FONT)));
    job
}

/// Responsive choices for the header's left-hand block at a given header width.
#[derive(Debug, Clone, Copy, PartialEq)]
struct HeaderLayout {
    /// Show the "SLING" wordmark next to the logo.
    wordmark: bool,
    /// Fixed width of the profile picker; long names are cut with "…" instead of growing it.
    combo_w: f32,
}

impl HeaderLayout {
    fn for_width(w: f32) -> Self {
        Self {
            wordmark: w >= 1000.0,
            combo_w: if w >= 1300.0 {
                220.0
            } else if w >= 900.0 {
                160.0
            } else {
                116.0
            },
        }
    }
}

/// Placeholder for a filter box `w` px wide: as much of the full hint as fits, cut at a
/// whole phrase rather than mid-word.
fn filter_hint(w: f32) -> &'static str {
    if w >= 330.0 {
        "Ctrl+K  Filter IP, host, <10ms, port:22, loss…"
    } else if w >= 220.0 {
        "Ctrl+K  Filter IP, host, <10ms…"
    } else if w >= 110.0 {
        "Ctrl+K  Filter…"
    } else {
        "Filter…"
    }
}

/// Widest the filter box gets.
const FILTER_MAX_W: f32 = 900.0;
/// Narrowest the filter box gets; below this it would be unusable.
const FILTER_MIN_W: f32 = 36.0;
/// First-frame guesses for the measured widths of the right-hand controls and of the
/// match count + clear button that follow a non-empty filter.
const FALLBACK_RIGHT_W: f32 = 440.0;
const FALLBACK_EXTRAS_W: f32 = 48.0;

/// Width of the filter box given the width left in the header row (`avail`), the width of
/// the right-aligned controls, the width of the items that follow the box, and the item
/// spacing that separates the box (or its trailing items) from the right-hand block.
fn filter_box_width(avail: f32, right_w: f32, extras_w: f32, spacing: f32) -> f32 {
    // Constant bounds (MIN < MAX), so `clamp` cannot panic here.
    (avail - right_w - extras_w - spacing).clamp(FILTER_MIN_W, FILTER_MAX_W)
}

pub fn render_status_footer(
    ctx: &egui::Context,
    snap: &EngineSnapshot,
    config_label: &str,
    toast: Option<&str>,
    p: &Palette,
) {
    egui::TopBottomPanel::bottom("sling_footer")
        .exact_height(24.0)
        .frame(
            egui::Frame::new()
                .fill(p.bg_panel)
                .stroke(Stroke::new(1.0_f32, p.border))
                .inner_margin(egui::Margin::symmetric(14, 0)),
        )
        .show(ctx, |ui| {
            ui.horizontal_centered(|ui| {
                ui.spacing_mut().item_spacing.x = 12.0;

                ui.label(
                    egui::RichText::new(format!("{} ONLINE", snap.alive_count))
                        .font(mono(9.8))
                        .color(p.emerald),
                );
                if snap.degraded_count > 0 {
                    ui.label(
                        egui::RichText::new(format!("{} DEGRADED", snap.degraded_count))
                            .font(mono(9.8))
                            .color(p.amber),
                    );
                }
                if snap.down_count > 0 {
                    ui.label(
                        egui::RichText::new(format!("{} OFFLINE", snap.down_count))
                            .font(mono(9.8))
                            .color(p.crimson),
                    );
                }

                ui.label(
                    egui::RichText::new(format!("MEDIAN {}", format_rtt(snap.median_rtt_ms)))
                        .font(mono(9.8))
                        .color(p.text_secondary),
                );
                ui.label(
                    egui::RichText::new(format!("{:.0} PROBES/S", snap.probes_per_sec))
                        .font(mono(9.8))
                        .color(p.text_muted),
                );

                if let Some(msg) = toast {
                    ui.label(egui::RichText::new(format!("|  {}", msg)).font(sans(10.5)).color(p.cyan));
                }

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 12.0;
                    ui.label(egui::RichText::new(config_label).font(mono(9.3)).color(p.text_muted));
                    ui.label(
                        egui::RichText::new(&snap.icmp_mode_label)
                            .font(mono(9.3))
                            .color(p.text_secondary),
                    );
                });
            });
        });
}

fn vertical_divider(ui: &mut egui::Ui, p: &Palette) {
    let (r, _) = ui.allocate_exact_size(Vec2::new(1.0, 20.0), Sense::hover());
    ui.painter().line_segment([r.center_top(), r.center_bottom()], Stroke::new(1.0_f32, p.border));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_box_takes_free_space_up_to_max() {
        assert_eq!(filter_box_width(2000.0, 430.0, 0.0, 10.0), FILTER_MAX_W);
        assert_eq!(filter_box_width(1000.0, 430.0, 0.0, 10.0), 560.0);
        assert_eq!(filter_box_width(600.0, 430.0, 0.0, 10.0), 160.0);
        assert_eq!(filter_box_width(600.0, 430.0, 48.0, 10.0), 112.0);
    }

    #[test]
    fn filter_box_never_exceeds_free_space_when_room_for_minimum() {
        for avail in (0..=1200).map(|a| a as f32) {
            let w = filter_box_width(avail, 430.0, 48.0, 10.0);
            assert!((FILTER_MIN_W..=FILTER_MAX_W).contains(&w));
            if avail - 430.0 - 48.0 - 10.0 >= FILTER_MIN_W {
                assert!(w + 430.0 + 48.0 + 10.0 <= avail);
            }
        }
    }

    #[test]
    fn header_left_block_shrinks_on_narrow_windows() {
        let narrow = HeaderLayout::for_width(812.0);
        assert!(!narrow.wordmark);
        assert!(narrow.combo_w < 140.0);
        let wide = HeaderLayout::for_width(1892.0);
        assert!(wide.wordmark);
        assert!(wide.combo_w > narrow.combo_w);
    }

    #[test]
    fn filter_hint_gets_shorter_with_the_box() {
        let widths = [60.0, 150.0, 250.0, 400.0];
        let lens: Vec<usize> = widths
            .iter()
            .map(|&w| filter_hint(w).chars().count())
            .collect();
        assert!(lens.windows(2).all(|w| w[0] < w[1]), "{:?}", lens);
    }
}
