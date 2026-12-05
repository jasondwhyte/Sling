//! Settings window: probing behaviour and timing, applied to the engine immediately, and
//! updates.

use crate::model::AppConfig;
use crate::ui::theme::{sans, Palette};
use crate::ui::updates::{render_updates_section, Updater, UpdatesAction};
use eframe::egui::{self, Vec2};

/// Live interval choices offered by the slider (ms); the engine floor is 250 ms.
const LIVE_MIN_MS: u64 = 250;
const LIVE_MAX_MS: u64 = 10_000;
/// Background sweep period choices (seconds); 0 turns the background sweep off.
const SWEEP_CHOICES: [u64; 7] = [0, 30, 45, 60, 120, 300, 600];

fn sweep_label(secs: u64) -> String {
    match secs {
        0 => "Off".to_string(),
        s if s % 60 == 0 => format!("Every {} min", s / 60),
        s => format!("Every {} s", s),
    }
}

/// What happened in the settings window this frame.
pub struct SettingsOutcome {
    /// A setting changed (the caller saves the config and pushes the new settings to the
    /// engine).
    pub changed: bool,
    pub updates: UpdatesAction,
}

/// Renders the settings window while `open`.
pub fn render_settings_window(
    ctx: &egui::Context,
    open: &mut bool,
    cfg: &mut AppConfig,
    updater: &mut Updater,
    p: &Palette,
) -> SettingsOutcome {
    let mut updates_action = UpdatesAction::None;
    if !*open {
        return SettingsOutcome {
            changed: false,
            updates: updates_action,
        };
    }
    let before = (
        cfg.service_scan,
        cfg.tcp_sweep_fallback,
        cfg.live_interval_ms,
        cfg.background_sweep_secs,
        cfg.updates.clone(),
    );
    let mut keep_open = true;
    let mut close_clicked = false;
    // Scroll rather than run off a short window (small window or high display scale).
    let max_body_h = (ctx.screen_rect().height() - 110.0).max(120.0);

    egui::Window::new("Settings")
        .open(&mut keep_open)
        .collapsible(false)
        .resizable(false)
        .default_width(440.0)
        .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
        .show(ctx, |ui| {
            ui.set_max_width(440.0);
            let note = |ui: &mut egui::Ui, text: &str| {
                ui.add(egui::Label::new(egui::RichText::new(text).font(sans(10.5)).color(p.text_muted)).wrap());
            };
            egui::ScrollArea::vertical()
                .max_height(max_body_h)
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    ui.label(egui::RichText::new("Discovery & probing").font(sans(12.5)).strong().color(p.text_primary));
                    ui.add_space(4.0);
                    ui.checkbox(&mut cfg.service_scan, "Identify devices by checking common service ports");
                    note(
                        ui,
                        "Connects to 15 TCP ports (SSH, HTTP, SMB, RDP, printers, cameras…) on each discovered \
                         LAN host and 3 on WAN endpoints, to pick device badges. Off: badges come from names \
                         and vendors only.",
                    );
                    ui.add_space(6.0);
                    ui.checkbox(&mut cfg.tcp_sweep_fallback, "TCP fallback during discovery sweeps");
                    note(
                        ui,
                        "Tries TCP 443/80/22/445 on addresses that do not answer ping, to find hosts behind \
                         firewalls. Off: sweeps use ICMP only.",
                    );

                    ui.add_space(12.0);
                    ui.label(egui::RichText::new("Timing").font(sans(12.5)).strong().color(p.text_primary));
                    ui.add_space(4.0);
                    egui::Grid::new("sling_settings_timing")
                        .num_columns(2)
                        .spacing([12.0, 8.0])
                        .show(ui, |ui| {
                            ui.label("Live ping interval");
                            let mut ms = cfg.live_interval_ms.clamp(LIVE_MIN_MS, LIVE_MAX_MS);
                            if ui
                                .add(
                                    egui::Slider::new(&mut ms, LIVE_MIN_MS..=LIVE_MAX_MS)
                                        .logarithmic(true)
                                        .suffix(" ms"),
                                )
                                .changed()
                            {
                                cfg.live_interval_ms = ms;
                            }
                            ui.end_row();

                            ui.label("Background sweep");
                            egui::ComboBox::from_id_salt("sling_settings_sweep")
                                .selected_text(sweep_label(cfg.background_sweep_secs))
                                .show_ui(ui, |ui| {
                                    let mut choices = SWEEP_CHOICES.to_vec();
                                    if !choices.contains(&cfg.background_sweep_secs) {
                                        choices.push(cfg.background_sweep_secs);
                                        choices.sort_unstable();
                                    }
                                    for secs in choices {
                                        ui.selectable_value(&mut cfg.background_sweep_secs, secs, sweep_label(secs));
                                    }
                                });
                            ui.end_row();
                        });
                    note(ui, "Changes apply immediately and are saved with your profiles.");

                    ui.add_space(12.0);
                    updates_action = render_updates_section(ui, updater, &mut cfg.updates, p);
                });

            ui.add_space(10.0);
            ui.allocate_ui_with_layout(
                Vec2::new(ui.available_width(), 24.0),
                egui::Layout::right_to_left(egui::Align::Center),
                |ui| {
                    if ui.button("Close").clicked() {
                        close_clicked = true;
                    }
                },
            );
        });

    if !keep_open || close_clicked {
        *open = false;
    }
    let changed = before
        != (
            cfg.service_scan,
            cfg.tcp_sweep_fallback,
            cfg.live_interval_ms,
            cfg.background_sweep_secs,
            cfg.updates.clone(),
        );
    SettingsOutcome {
        changed,
        updates: updates_action,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sweep_labels_read_naturally() {
        assert_eq!(sweep_label(0), "Off");
        assert_eq!(sweep_label(45), "Every 45 s");
        assert_eq!(sweep_label(120), "Every 2 min");
    }
}
