pub mod header;
pub mod inspector;
pub mod profile_modal;
pub mod radar;
pub mod table;
pub mod theme;
pub mod wafer;

use crate::cidr::compile_profile;
use crate::config::{save_config, ConfigStorage};
use crate::engine::{EngineCommand, EngineHandle};
use crate::export::{build_csv_export, build_json_export, write_export_file};
use crate::filter::HostFilter;
use crate::model::{AppConfig, LensMode, ThemeMode};
use crate::ui::header::{render_status_footer, render_top_header, HeaderAction};
use crate::ui::inspector::{render_inspector_panel, AliasEditState, InspectorAction};
use crate::ui::profile_modal::{render_profile_modal, ModalOutcome, ProfileEditorState};
use crate::ui::radar::{render_orbital_radar, RadarViewState};
use crate::ui::table::{render_table_lens, TableViewState};
use crate::ui::theme::{apply_egui_theme, Palette};
use crate::ui::wafer::render_wafer_deck;
use eframe::egui::{self, Key, Modifiers, Stroke};
use std::net::IpAddr;
use std::time::{Duration, Instant};

pub struct SlingApp {
    cfg: AppConfig,
    storage: ConfigStorage,
    engine: EngineHandle,
    selected_host: Option<IpAddr>,
    last_focused_sent: Option<IpAddr>,
    filter_text: String,
    focus_filter_next: bool,
    radar_state: RadarViewState,
    table_state: TableViewState,
    profile_modal: ProfileEditorState,
    pulse_phase: f32,
    last_frame: Instant,
    theme_applied: Option<ThemeMode>,
    toast: Option<(String, Instant)>,
    config_footer_label: String,
    split_ratio: f32,
    alias_edit: AliasEditState,
}

/// Minimum width of each pane in the Split lens.
const MIN_SPLIT_PANE_W: f32 = 280.0;

/// How the Split lens divides the canvas for a given frame.
#[derive(Debug, Clone, Copy, PartialEq)]
enum SplitLayout {
    /// Canvas too narrow for two panes: render a single lens (wafers) without divider.
    Single,
    /// Radar pane width (`left`) and wafer pane width (`right`); `left + right == total`.
    Split { left: f32, right: f32 },
}

/// Compute the Split lens pane widths. Never panics: falls back to `Single` when the canvas
/// cannot fit two `MIN_SPLIT_PANE_W` panes (or the width is not a finite number).
fn compute_split_layout(total_w: f32, ratio: f32) -> SplitLayout {
    if !total_w.is_finite() || total_w < 2.0 * MIN_SPLIT_PANE_W {
        return SplitLayout::Single;
    }
    let ratio = if ratio.is_finite() { ratio } else { 0.5 };
    let left = (total_w * ratio).clamp(MIN_SPLIT_PANE_W, total_w - MIN_SPLIT_PANE_W);
    SplitLayout::Split {
        left,
        right: total_w - left,
    }
}

impl SlingApp {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        cfg: AppConfig,
        storage: ConfigStorage,
    ) -> Self {
        let active_profile = cfg
            .profiles
            .iter()
            .find(|p| p.id == cfg.active_profile_id)
            .cloned()
            .unwrap_or_else(|| cfg.profiles[0].clone());

        let compiled = compile_profile(&active_profile, true);
        let engine = EngineHandle::spawn(compiled, cfg.live_interval_ms, cfg.background_sweep_secs);

        let palette = Palette::for_mode(cfg.theme);
        apply_egui_theme(&cc.egui_ctx, &palette);

        let config_footer_label = if storage.is_portable_sidecar {
            format!(
                "PORTABLE {}",
                storage
                    .path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("sling.json")
            )
        } else {
            "CONFIG OS-DIR".to_string()
        };

        Self {
            theme_applied: Some(cfg.theme),
            cfg,
            storage,
            engine,
            selected_host: None,
            last_focused_sent: None,
            filter_text: String::new(),
            focus_filter_next: false,
            radar_state: RadarViewState::default(),
            table_state: TableViewState::default(),
            profile_modal: ProfileEditorState::default(),
            pulse_phase: 0.0,
            last_frame: Instant::now(),
            toast: None,
            config_footer_label,
            split_ratio: 0.48,
            alias_edit: AliasEditState::default(),
        }
    }

    fn show_toast(&mut self, msg: impl Into<String>) {
        self.toast = Some((msg.into(), Instant::now()));
    }

    /// Ask the engine for a discovery sweep; the engine ignores sweeps while paused, so say so.
    fn trigger_sweep(&mut self, paused: bool, ok_msg: &str) {
        if paused {
            self.show_toast("Sweep unavailable while paused (resume telemetry first)");
        } else {
            self.engine.send(EngineCommand::TriggerSweep);
            self.show_toast(ok_msg.to_string());
        }
    }

    /// Commit any pending alias edit if the selection moved away from its host, and write the
    /// config file if an alias commit is still unsaved.
    fn sync_alias_edit(&mut self) {
        self.alias_edit
            .sync_selection(self.selected_host, &mut self.cfg.annotations);
        if self.alias_edit.take_persist_request() {
            self.persist_config();
        }
    }

    fn persist_config(&mut self) {
        if let Err(err) = save_config(&self.storage, &self.cfg) {
            self.show_toast(format!("Config save warning: {}", err));
        }
    }

    fn switch_profile(&mut self, profile_id: &str) {
        if let Some(prof) = self.cfg.profiles.iter().find(|p| p.id == profile_id).cloned() {
            self.cfg.active_profile_id = prof.id.clone();
            let compiled = compile_profile(&prof, true);
            self.radar_state.smooth_radius.clear();
            self.selected_host = None;
            self.engine.send(EngineCommand::LoadProfile(compiled));
            self.persist_config();
            self.show_toast(format!("Switched to profile '{}'", prof.name));
        }
    }

    fn export_dir(&self) -> std::path::PathBuf {
        self.storage
            .path
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| std::path::PathBuf::from("."))
    }
}

impl eframe::App for SlingApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let now = Instant::now();
        let dt = now.duration_since(self.last_frame).as_secs_f32().clamp(0.001, 0.1);
        self.last_frame = now;

        // Re-apply theme whenever toggled
        let p = Palette::for_mode(self.cfg.theme);
        if self.theme_applied != Some(self.cfg.theme) {
            apply_egui_theme(ctx, &p);
            self.theme_applied = Some(self.cfg.theme);
        }

        // Expire toast after 4 seconds
        if let Some((_, ts)) = &self.toast {
            if now.duration_since(*ts) > Duration::from_secs(4) {
                self.toast = None;
            }
        }

        // Read snapshot with minimal lock duration
        let snap = self
            .engine
            .snapshot
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();

        if !snap.paused {
            self.pulse_phase = (self.pulse_phase + dt * 1.9) % std::f32::consts::TAU;
        }

        // Global keyboard shortcuts (ignored when typing into a TextEdit)
        let wants_kb = ctx.wants_keyboard_input();
        let mut shortcut_changed_cfg = false;
        let mut shortcut_sweep = false;
        ctx.input(|i| {
            if i.modifiers.matches_logically(Modifiers::CTRL) && i.key_pressed(Key::K) {
                self.focus_filter_next = true;
            }
            if !wants_kb && !self.profile_modal.open {
                let lens_key = [
                    (Key::Num1, LensMode::Split),
                    (Key::Num2, LensMode::Radar),
                    (Key::Num3, LensMode::Wafers),
                    (Key::Num4, LensMode::Table),
                ]
                .into_iter()
                .find(|(k, _)| i.key_pressed(*k));
                if i.key_pressed(Key::Slash) {
                    self.focus_filter_next = true;
                } else if let Some((_, mode)) = lens_key {
                    if self.cfg.lens != mode {
                        self.cfg.lens = mode;
                        shortcut_changed_cfg = true;
                    }
                } else if i.key_pressed(Key::Space) {
                    self.engine.send(EngineCommand::SetPaused(!snap.paused));
                } else if i.key_pressed(Key::S) {
                    shortcut_sweep = true;
                } else if i.key_pressed(Key::T) {
                    self.cfg.theme = match self.cfg.theme {
                        ThemeMode::Obsidian => ThemeMode::Daylight,
                        ThemeMode::Daylight => ThemeMode::Obsidian,
                    };
                    shortcut_changed_cfg = true;
                }
            }
            if i.key_pressed(Key::Escape) {
                if self.profile_modal.open {
                    self.profile_modal.open = false;
                } else if !self.filter_text.is_empty() && wants_kb {
                    self.filter_text.clear();
                } else if self.selected_host.is_some() {
                    self.selected_host = None;
                }
            }
        });
        if shortcut_changed_cfg {
            self.persist_config();
        }
        if shortcut_sweep {
            self.trigger_sweep(snap.paused, "Triggered CIDR discovery sweep");
        }

        // Parse active smart filter & count live matches
        let filter = HostFilter::parse(&self.filter_text);
        let match_count = if filter.is_empty() {
            None
        } else {
            let cnt = snap
                .hosts
                .values()
                .filter(|h| {
                    let ann = self.cfg.annotations.get(&h.ip.to_string());
                    filter.matches(h, ann)
                })
                .count();
            Some(cnt)
        };

        // 1. Top Command Header
        let header_action = render_top_header(
            ctx,
            &self.cfg,
            &snap,
            &mut self.filter_text,
            &mut self.focus_filter_next,
            match_count,
            self.pulse_phase,
            &p,
        );

        match header_action {
            HeaderAction::None => {}
            HeaderAction::SelectProfile(id) => self.switch_profile(&id),
            HeaderAction::OpenProfileModal => self.profile_modal.open_from(&self.cfg),
            HeaderAction::TriggerSweep => {
                self.trigger_sweep(snap.paused, "Running full CIDR discovery sweep…");
            }
            HeaderAction::TogglePause => {
                let next = !snap.paused;
                self.engine.send(EngineCommand::SetPaused(next));
                self.show_toast(if next {
                    "Telemetry paused"
                } else {
                    "Live telemetry resumed"
                });
            }
            HeaderAction::SetLens(mode) => {
                self.cfg.lens = mode;
                self.persist_config();
            }
            HeaderAction::ToggleTheme => {
                self.cfg.theme = match self.cfg.theme {
                    ThemeMode::Obsidian => ThemeMode::Daylight,
                    ThemeMode::Daylight => ThemeMode::Obsidian,
                };
                self.persist_config();
            }
            HeaderAction::ExportJsonFile => {
                match build_json_export(&snap, &self.cfg.annotations, true)
                    .and_then(|j| write_export_file(&self.export_dir(), "json", &j))
                {
                    Ok(path) => self.show_toast(format!("Saved {}", path.display())),
                    Err(e) => self.show_toast(e),
                }
            }
            HeaderAction::ExportCsvFile => {
                let csv = build_csv_export(&snap, &self.cfg.annotations, true);
                match write_export_file(&self.export_dir(), "csv", &csv) {
                    Ok(path) => self.show_toast(format!("Saved {}", path.display())),
                    Err(e) => self.show_toast(e),
                }
            }
            HeaderAction::CopyJson => match build_json_export(&snap, &self.cfg.annotations, true) {
                Ok(j) => {
                    ctx.copy_text(j);
                    self.show_toast("Copied JSON report to clipboard");
                }
                Err(e) => self.show_toast(e),
            },
            HeaderAction::CopyCsv => {
                let csv = build_csv_export(&snap, &self.cfg.annotations, true);
                ctx.copy_text(csv);
                self.show_toast("Copied CSV report to clipboard");
            }
        }

        // 2. Bottom Telemetry Status Footer
        let toast_str = self.toast.as_ref().map(|(s, _)| s.as_str());
        render_status_footer(ctx, &snap, &self.config_footer_label, toast_str, &p);

        // 3. Contextual Right-Side Host Sparkline Inspector
        // Commit an unsaved alias edit if the selection changed (or the inspector closed).
        self.sync_alias_edit();
        if let Some(sel_ip) = self.selected_host {
            let mut inspector_action = InspectorAction::None;
            egui::SidePanel::right("sling_inspector")
                .exact_width(316.0)
                .resizable(false)
                .frame(
                    egui::Frame::new()
                        .fill(p.bg_panel)
                        .stroke(Stroke::new(1.0_f32, p.border))
                        .inner_margin(egui::Margin::symmetric(14, 12)),
                )
                .show(ctx, |ui| {
                    inspector_action = render_inspector_panel(
                        ui,
                        sel_ip,
                        &snap,
                        &mut self.cfg.annotations,
                        &mut self.alias_edit,
                        &p,
                    );
                });

            match inspector_action {
                InspectorAction::None => {}
                InspectorAction::Close => self.selected_host = None,
                InspectorAction::AnnotationChanged => self.persist_config(),
                InspectorAction::CopiedToast(m) => self.show_toast(m),
            }
            // Commits a pending alias edit if the inspector just closed, and writes the config
            // once if an alias was committed this frame.
            self.sync_alias_edit();
        }

        // Sync focused turbo ping target to engine whenever selection changes
        if self.selected_host != self.last_focused_sent {
            self.last_focused_sent = self.selected_host;
            self.engine
                .send(EngineCommand::SetFocusedHost(self.selected_host));
        }

        // 4. Primary Uncluttered Canvas Stage
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(p.bg_canvas).inner_margin(egui::Margin::ZERO))
            .show(ctx, |ui| {
                let full = ui.available_rect_before_wrap();
                let split_layout = compute_split_layout(full.width(), self.split_ratio);
                // Too narrow for two panes this frame: show wafers only (cfg.lens unchanged).
                let lens = match (self.cfg.lens, split_layout) {
                    (LensMode::Split, SplitLayout::Single) => LensMode::Wafers,
                    (mode, _) => mode,
                };
                match lens {
                    LensMode::Split => {
                        let SplitLayout::Split { left: radar_w, .. } = split_layout else {
                            return;
                        };
                        let split_x = full.left() + radar_w;

                        let left_rect = egui::Rect::from_min_max(full.left_top(), egui::Pos2::new(split_x, full.bottom()));
                        let right_rect = egui::Rect::from_min_max(egui::Pos2::new(split_x + 1.0, full.top()), full.right_bottom());

                        ui.scope_builder(egui::UiBuilder::new().max_rect(left_rect), |ui| {
                            render_orbital_radar(
                                ui,
                                &snap,
                                &self.cfg.annotations,
                                &filter,
                                &mut self.selected_host,
                                &mut self.radar_state,
                                &p,
                                dt,
                            );
                        });

                        // Hairline vertical split divider with subtle drag handle
                        let div_rect = egui::Rect::from_center_size(
                            egui::Pos2::new(split_x, full.center().y),
                            egui::Vec2::new(7.0, full.height()),
                        );
                        let div_resp = ui.interact(div_rect, ui.id().with("split_div"), egui::Sense::drag());
                        if div_resp.hovered() || div_resp.dragged() {
                            ui.ctx().set_cursor_icon(egui::CursorIcon::ResizeHorizontal);
                        }
                        if div_resp.dragged() && full.width() > 560.0 {
                            self.split_ratio = ((self.split_ratio * full.width() + div_resp.drag_delta().x)
                                / full.width())
                            .clamp(0.28, 0.72);
                        }
                        ui.painter().line_segment(
                            [egui::Pos2::new(split_x, full.top()), egui::Pos2::new(split_x, full.bottom())],
                            Stroke::new(1.0_f32, if div_resp.hovered() || div_resp.dragged() { p.accent } else { p.border }),
                        );

                        ui.scope_builder(egui::UiBuilder::new().max_rect(right_rect), |ui| {
                            render_wafer_deck(
                                ui,
                                &snap,
                                &self.cfg.annotations,
                                &filter,
                                &mut self.selected_host,
                                &p,
                            );
                        });
                    }
                    LensMode::Radar => {
                        render_orbital_radar(
                            ui,
                            &snap,
                            &self.cfg.annotations,
                            &filter,
                            &mut self.selected_host,
                            &mut self.radar_state,
                            &p,
                            dt,
                        );
                    }
                    LensMode::Wafers => {
                        render_wafer_deck(
                            ui,
                            &snap,
                            &self.cfg.annotations,
                            &filter,
                            &mut self.selected_host,
                            &p,
                        );
                    }
                    LensMode::Table => {
                        render_table_lens(
                            ui,
                            &snap,
                            &self.cfg.annotations,
                            &filter,
                            &mut self.selected_host,
                            &mut self.table_state,
                            &p,
                        );
                    }
                }
            });

        // 5. Profile & Group Editor Modal
        if let ModalOutcome::Applied {
            profiles,
            active_profile_id,
        } = render_profile_modal(ctx, &mut self.profile_modal, &p)
        {
            self.cfg.profiles = profiles;
            self.switch_profile(&active_profile_id);
        }

        // Smooth 60fps telemetry animation when live, low-power idle when paused
        if !snap.paused {
            ctx.request_repaint_after(Duration::from_millis(16));
        } else {
            ctx.request_repaint_after(Duration::from_millis(250));
        }
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        // Don't lose an alias that was being typed when the window closed.
        if self.alias_edit.commit(&mut self.cfg.annotations) {
            self.alias_edit.take_persist_request();
            self.persist_config();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_layout_too_narrow_is_single_pane() {
        assert_eq!(compute_split_layout(400.0, 0.48), SplitLayout::Single);
        assert_eq!(compute_split_layout(524.0, 0.48), SplitLayout::Single);
        assert_eq!(compute_split_layout(559.9, 0.48), SplitLayout::Single);
        assert_eq!(compute_split_layout(0.0, 0.48), SplitLayout::Single);
        assert_eq!(compute_split_layout(f32::NAN, 0.48), SplitLayout::Single);
    }

    #[test]
    fn split_layout_exact_minimum_gives_two_min_panes() {
        assert_eq!(
            compute_split_layout(560.0, 0.48),
            SplitLayout::Split {
                left: 280.0,
                right: 280.0
            }
        );
    }

    #[test]
    fn split_layout_wide_canvas_follows_ratio_and_clamps() {
        let SplitLayout::Split { left, right } = compute_split_layout(1200.0, 0.48) else {
            panic!("1200px canvas should split");
        };
        assert!((left - 576.0).abs() < 0.01, "left = {left}");
        assert!((right - 624.0).abs() < 0.01, "right = {right}");
        assert!((left + right - 1200.0).abs() < 0.01);
        // Extreme ratios still respect the minimum pane width on both sides.
        assert_eq!(
            compute_split_layout(1200.0, 0.01),
            SplitLayout::Split {
                left: 280.0,
                right: 920.0
            }
        );
        assert_eq!(
            compute_split_layout(1200.0, 0.99),
            SplitLayout::Split {
                left: 920.0,
                right: 280.0
            }
        );
    }
}
