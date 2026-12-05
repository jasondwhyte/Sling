pub mod header;
pub mod inspector;
pub mod profile_modal;
pub mod radar;
pub mod settings;
pub mod table;
pub mod theme;
pub mod updates;
pub mod wafer;

use crate::cidr::compile_profile;
use crate::config::{save_config, ConfigStorage, LoadedConfig};
use crate::engine::{EngineCommand, EngineHandle, EngineSettings};
use crate::export::{build_csv_export, build_json_export, write_export_file};
use crate::filter::HostFilter;
use crate::model::{AppConfig, CompiledProfile, LensMode, Profile, ThemeMode};
use crate::ui::header::{render_status_footer, render_top_header, HeaderAction};
use crate::ui::inspector::{
    render_inspector_panel, AliasEditState, InspectorAction, INSPECTOR_SCROLL_GUTTER,
};
use crate::ui::profile_modal::{render_profile_modal, ModalOutcome, ProfileEditorState};
use crate::ui::radar::{render_orbital_radar, RadarViewState};
use crate::ui::settings::render_settings_window;
use crate::ui::table::{render_table_lens, TableViewState};
use crate::ui::theme::{apply_egui_theme, Palette};
use crate::ui::updates::{Updater, UpdatesAction};
use crate::ui::wafer::render_wafer_deck;
use eframe::egui::{self, Key, KeyboardShortcut, Modifiers, Stroke};
use std::net::IpAddr;
use std::sync::{mpsc, Arc, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

/// How long an ordinary status toast stays visible.
const TOAST_TTL: Duration = Duration::from_secs(4);
/// Toasts summarising skipped / unresolved targets get a little longer.
const UNRESOLVED_TOAST_TTL: Duration = Duration::from_secs(8);
/// The startup config warning stays up much longer than ordinary toasts.
const CONFIG_WARNING_TTL: Duration = Duration::from_secs(15);
/// Minimum gap between repeated "config not saved" toasts.
const SAVE_BLOCKED_TOAST_GAP: Duration = Duration::from_secs(5);
const RESOLVING_TOAST: &str = "Resolving hostnames…";

struct Toast {
    msg: String,
    shown_at: Instant,
    ttl: Duration,
    /// This is the "resolving hostnames" notice; cleared once the resolve finishes.
    resolving: bool,
}

impl Toast {
    fn new(msg: String, ttl: Duration) -> Self {
        Self {
            msg,
            shown_at: Instant::now(),
            ttl,
            resolving: false,
        }
    }

    fn expired(&self, now: Instant) -> bool {
        now.duration_since(self.shown_at) > self.ttl
    }
}

/// Runs DNS-enabled profile compiles on short-lived worker threads so hostname lookups never
/// block the UI thread. Every request is numbered; only the result of the most recent
/// request is delivered, and `cancel` discards whatever is still in flight.
struct ProfileResolver {
    tx: mpsc::Sender<(u64, CompiledProfile)>,
    rx: mpsc::Receiver<(u64, CompiledProfile)>,
    latest: u64,
    pending: bool,
}

impl ProfileResolver {
    fn new() -> Self {
        let (tx, rx) = mpsc::channel();
        Self {
            tx,
            rx,
            latest: 0,
            pending: false,
        }
    }

    /// Start a new request, superseding any earlier one. Returns its id.
    fn begin(&mut self) -> u64 {
        self.latest += 1;
        self.pending = true;
        self.latest
    }

    /// Forget any in-flight request; its result will be discarded.
    fn cancel(&mut self) {
        self.latest += 1;
        self.pending = false;
    }

    fn is_pending(&self) -> bool {
        self.pending
    }

    /// Compile `profile` with DNS on a worker thread; `ctx` is woken when the result is ready.
    fn request(&mut self, profile: Profile, ctx: egui::Context) {
        let id = self.begin();
        let tx = self.tx.clone();
        let spawned = thread::Builder::new()
            .name("sling-resolve".into())
            .spawn(move || {
                let compiled = compile_profile(&profile, true);
                let _ = tx.send((id, compiled));
                ctx.request_repaint();
            });
        if spawned.is_err() {
            // Keep the DNS-less compile that is already loaded.
            self.pending = false;
        }
    }

    /// Return the result of the latest request if it has arrived; stale results are dropped.
    fn poll(&mut self) -> Option<CompiledProfile> {
        let mut result = None;
        while let Ok((id, compiled)) = self.rx.try_recv() {
            if self.pending && id == self.latest {
                result = Some(compiled);
            }
        }
        if result.is_some() {
            self.pending = false;
        }
        result
    }
}

/// One-line summary of a compile's unresolved / skipped specs, if there are any.
fn summarize_unresolved(specs: &[(String, String)]) -> Option<String> {
    let (group, msg) = specs.first()?;
    Some(if specs.len() == 1 {
        format!("1 target issue in '{}': {}", group, msg)
    } else {
        format!(
            "{} target issues; first in '{}': {}",
            specs.len(),
            group,
            msg
        )
    })
}

/// Repaint cadence: 60 fps while live and focused, ~10 fps while live in the background,
/// 4 fps while paused.
fn repaint_interval(paused: bool, focused: bool) -> Duration {
    if paused {
        Duration::from_millis(250)
    } else if focused {
        Duration::from_millis(16)
    } else {
        Duration::from_millis(100)
    }
}

/// True if a rate-limited notice last shown at `last` may be shown again at `now`.
fn notice_due(last: Option<Instant>, now: Instant, gap: Duration) -> bool {
    match last {
        Some(t) => now.duration_since(t) >= gap,
        None => true,
    }
}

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
    settings_open: bool,
    /// A setting changed but has not been written yet (see the settings window).
    settings_unsaved: bool,
    pulse_phase: f32,
    last_frame: Instant,
    theme_applied: Option<ThemeMode>,
    toast: Option<Toast>,
    /// Long-lived notice (startup config warning) shown whenever no ordinary toast is up.
    sticky_toast: Option<Toast>,
    config_footer_label: String,
    split_ratio: f32,
    alias_edit: AliasEditState,
    ctx: egui::Context,
    resolver: ProfileResolver,
    /// The on-disk config must not be overwritten (see `LoadedConfig::saving_blocked`).
    saving_blocked: bool,
    last_save_blocked_toast: Option<Instant>,
    /// A config write was requested this frame; written once at the end of `update`.
    config_dirty: bool,
    /// Update checks and installs from GitHub Releases.
    updater: Updater,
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
        loaded: LoadedConfig,
        storage: ConfigStorage,
    ) -> Self {
        let LoadedConfig {
            config: cfg,
            warning: config_warning,
            saving_blocked,
            ..
        } = loaded;
        let active_profile = cfg
            .profiles
            .iter()
            .find(|p| p.id == cfg.active_profile_id)
            .cloned()
            .unwrap_or_else(|| cfg.profiles[0].clone());

        // Compile without DNS so IP / CIDR targets appear instantly; hostname targets (if
        // any) follow from a background DNS compile.
        let compiled = compile_profile(&active_profile, false);
        let needs_dns = compiled.needs_dns;
        let unresolved = summarize_unresolved(&compiled.unresolved_specs);
        let engine = EngineHandle::spawn(compiled, EngineSettings::from_config(&cfg));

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

        let mut app = Self {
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
            settings_open: false,
            settings_unsaved: false,
            pulse_phase: 0.0,
            last_frame: Instant::now(),
            toast: None,
            sticky_toast: config_warning.map(|w| Toast::new(w, CONFIG_WARNING_TTL)),
            config_footer_label,
            split_ratio: 0.48,
            alias_edit: AliasEditState::default(),
            ctx: cc.egui_ctx.clone(),
            resolver: ProfileResolver::new(),
            saving_blocked,
            last_save_blocked_toast: None,
            config_dirty: false,
            updater: Updater::new(),
        };
        if needs_dns {
            // `update` shows the "Resolving hostnames…" toast while this is pending.
            app.resolver.request(active_profile, app.ctx.clone());
        } else if let Some(msg) = unresolved {
            app.show_toast_for(msg, UNRESOLVED_TOAST_TTL);
        }
        app
    }

    fn show_toast(&mut self, msg: impl Into<String>) {
        self.show_toast_for(msg, TOAST_TTL);
    }

    fn show_toast_for(&mut self, msg: impl Into<String>, ttl: Duration) {
        self.toast = Some(Toast::new(msg.into(), ttl));
    }

    fn show_resolving_toast(&mut self, msg: impl Into<String>) {
        let mut t = Toast::new(msg.into(), TOAST_TTL);
        t.resolving = true;
        self.toast = Some(t);
    }

    /// Load the DNS-resolved compile of the active profile delivered by the resolver.
    fn apply_resolved_profile(&mut self, compiled: CompiledProfile) {
        let summary = summarize_unresolved(&compiled.unresolved_specs);
        if let Some(sel) = self.selected_host {
            if !compiled.targets.iter().any(|t| t.ip == sel) {
                self.selected_host = None;
            }
        }
        // The engine forgets its focused host on LoadProfile; make sure it is re-sent.
        self.last_focused_sent = None;
        self.engine.send(EngineCommand::LoadProfile(compiled));
        match summary {
            Some(msg) => self.show_toast_for(msg, UNRESOLVED_TOAST_TTL),
            None => {
                if self.toast.as_ref().is_some_and(|t| t.resolving) {
                    self.toast = None;
                }
            }
        }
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

    /// Commit any pending alias edit if the selection moved away from its host, and request a
    /// config write if an alias commit is still unsaved.
    fn sync_alias_edit(&mut self) {
        self.alias_edit
            .sync_selection(self.selected_host, &mut self.cfg.annotations);
        if self.alias_edit.take_persist_request() {
            self.request_persist();
        }
    }

    /// Mark the config for writing; all requests in a frame are coalesced into one write.
    fn request_persist(&mut self) {
        self.config_dirty = true;
    }

    fn flush_persist(&mut self) {
        if std::mem::take(&mut self.config_dirty) {
            self.persist_config();
        }
    }

    fn persist_config(&mut self) {
        if self.saving_blocked {
            let now = Instant::now();
            if notice_due(self.last_save_blocked_toast, now, SAVE_BLOCKED_TOAST_GAP) {
                self.last_save_blocked_toast = Some(now);
                self.show_toast(
                    "Changes not saved: the existing config file could not be parsed or backed up, \
                     so it is left untouched. Fix or move it and restart Sling.",
                );
            }
            return;
        }
        if let Err(err) = save_config(&self.storage, &self.cfg) {
            self.show_toast(format!("Config save warning: {}", err));
        }
    }

    fn switch_profile(&mut self, profile_id: &str) {
        if let Some(prof) = self
            .cfg
            .profiles
            .iter()
            .find(|p| p.id == profile_id)
            .cloned()
        {
            self.cfg.active_profile_id = prof.id.clone();
            // DNS-less compile first (instant); resolve hostnames in the background only if
            // the profile actually has some.
            let compiled = compile_profile(&prof, false);
            let needs_dns = compiled.needs_dns;
            let summary = summarize_unresolved(&compiled.unresolved_specs);
            self.radar_state.smooth_radius.clear();
            self.selected_host = None;
            self.engine.send(EngineCommand::LoadProfile(compiled));
            self.request_persist();
            if needs_dns {
                let msg = format!("Switched to profile '{}' · {}", prof.name, RESOLVING_TOAST);
                self.resolver.request(prof, self.ctx.clone());
                self.show_resolving_toast(msg);
            } else {
                self.resolver.cancel();
                match summary {
                    Some(s) => self.show_toast_for(
                        format!("Switched to profile '{}' · {}", prof.name, s),
                        UNRESOLVED_TOAST_TTL,
                    ),
                    None => self.show_toast(format!("Switched to profile '{}'", prof.name)),
                }
            }
        }
    }

    fn export_dir(&self) -> std::path::PathBuf {
        crate::config::export_dir(&self.storage)
    }
}

impl eframe::App for SlingApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let now = Instant::now();
        let dt = now
            .duration_since(self.last_frame)
            .as_secs_f32()
            .clamp(0.001, 0.1);
        self.last_frame = now;

        // Re-apply theme whenever toggled
        let p = Palette::for_mode(self.cfg.theme);
        if self.theme_applied != Some(self.cfg.theme) {
            apply_egui_theme(ctx, &p);
            self.theme_applied = Some(self.cfg.theme);
        }

        // Expire toasts
        if self.toast.as_ref().is_some_and(|t| t.expired(now)) {
            self.toast = None;
        }
        if self.sticky_toast.as_ref().is_some_and(|t| t.expired(now)) {
            self.sticky_toast = None;
        }

        // Deliver a finished background DNS compile (stale results are discarded).
        if let Some(compiled) = self.resolver.poll() {
            self.apply_resolved_profile(compiled);
        }
        if self.resolver.is_pending() && self.toast.is_none() && self.sticky_toast.is_none() {
            self.show_resolving_toast(RESOLVING_TOAST);
        }

        // Hold the snapshot read lock for the frame instead of deep-cloning it. The Arc is
        // cloned first so the guard does not borrow `self`. While it is held the UI never waits
        // on the engine (commands go over a non-blocking channel) and never re-acquires the
        // lock; it is dropped before the end-of-frame config write. A poisoned lock still holds
        // the last snapshot the engine wrote, so render that rather than an empty default.
        let snapshot = Arc::clone(&self.engine.snapshot);
        let snap = snapshot.read().unwrap_or_else(PoisonError::into_inner);

        if !snap.paused {
            self.pulse_phase = (self.pulse_phase + dt * 1.9) % std::f32::consts::TAU;
        }

        // Global keyboard shortcuts (ignored when typing into a TextEdit)
        let wants_kb = ctx.wants_keyboard_input();
        // egui drops keyboard focus on Escape before `update` runs, so ask whether the filter
        // box held focus on the previous frame to let Esc clear it.
        let filter_was_focused =
            ctx.memory(|m| m.had_focus_last_frame(egui::Id::new("sling_filter_input")));
        let mut shortcut_changed_cfg = false;
        let mut shortcut_sweep = false;
        // Chords are matched on the key event's own modifiers: a quick tap can press and release
        // Ctrl before the frame runs, leaving the frame-level modifiers empty.
        let (ctrl_k, ctrl_comma) = ctx.input_mut(|i| {
            (
                i.consume_shortcut(&KeyboardShortcut::new(Modifiers::CTRL, Key::K)),
                i.consume_shortcut(&KeyboardShortcut::new(Modifiers::CTRL, Key::Comma)),
            )
        });
        if ctrl_k {
            self.focus_filter_next = true;
        }
        if ctrl_comma && !self.profile_modal.open {
            self.settings_open = true;
        }
        ctx.input(|i| {
            if !wants_kb && !self.profile_modal.open && !self.settings_open {
                let lens_key = [
                    (Key::Num1, LensMode::Split),
                    (Key::Num2, LensMode::Radar),
                    (Key::Num3, LensMode::Wafers),
                    (Key::Num4, LensMode::Table),
                ]
                .into_iter()
                .find(|(k, _)| i.key_pressed(*k));
                // Independent checks: on a slow frame several keys can arrive together, and
                // each must still take effect.
                if i.key_pressed(Key::Slash) {
                    self.focus_filter_next = true;
                }
                if let Some((_, mode)) = lens_key {
                    if self.cfg.lens != mode {
                        self.cfg.lens = mode;
                        shortcut_changed_cfg = true;
                    }
                }
                if i.key_pressed(Key::Space) {
                    self.engine.send(EngineCommand::SetPaused(!snap.paused));
                }
                if i.key_pressed(Key::S) {
                    shortcut_sweep = true;
                }
                if i.key_pressed(Key::T) {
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
                } else if self.settings_open {
                    self.settings_open = false;
                } else if !self.filter_text.is_empty() && (wants_kb || filter_was_focused) {
                    self.filter_text.clear();
                } else if self.selected_host.is_some() {
                    self.selected_host = None;
                }
            }
        });
        if shortcut_changed_cfg {
            self.request_persist();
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
                    let ann = self.cfg.annotations.get(&h.ip);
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
            self.updater.header_badge(&p).as_ref(),
            self.pulse_phase,
            &p,
        );

        match header_action {
            HeaderAction::None => {}
            HeaderAction::SelectProfile(id) => self.switch_profile(&id),
            HeaderAction::OpenProfileModal => self.profile_modal.open_from(&self.cfg),
            HeaderAction::OpenSettings => self.settings_open = true,
            HeaderAction::OpenUpdates => {
                self.settings_open = true;
                self.updater.reveal = true;
            }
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
                self.request_persist();
            }
            HeaderAction::ToggleTheme => {
                self.cfg.theme = match self.cfg.theme {
                    ThemeMode::Obsidian => ThemeMode::Daylight,
                    ThemeMode::Daylight => ThemeMode::Obsidian,
                };
                self.request_persist();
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
        let toast_str = self
            .toast
            .as_ref()
            .or(self.sticky_toast.as_ref())
            .map(|t| t.msg.as_str());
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
                        // Right margin is split with a gutter inside the inspector's scroll
                        // area so the floating scroll bar never covers content.
                        .inner_margin(egui::Margin {
                            left: 14,
                            right: 14 - INSPECTOR_SCROLL_GUTTER as i8,
                            top: 12,
                            bottom: 12,
                        }),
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
                InspectorAction::AnnotationChanged => self.request_persist(),
                InspectorAction::CopiedToast(m) => self.show_toast(m),
            }
            // Commits a pending alias edit if the inspector just closed; together with a pin
            // toggle this still produces a single config write at the end of the frame.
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
            .frame(
                egui::Frame::new()
                    .fill(p.bg_canvas)
                    .inner_margin(egui::Margin::ZERO),
            )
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

                        let left_rect = egui::Rect::from_min_max(
                            full.left_top(),
                            egui::Pos2::new(split_x, full.bottom()),
                        );
                        let right_rect = egui::Rect::from_min_max(
                            egui::Pos2::new(split_x + 1.0, full.top()),
                            full.right_bottom(),
                        );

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
                        let div_resp =
                            ui.interact(div_rect, ui.id().with("split_div"), egui::Sense::drag());
                        if div_resp.hovered() || div_resp.dragged() {
                            ui.ctx().set_cursor_icon(egui::CursorIcon::ResizeHorizontal);
                        }
                        if div_resp.dragged() && full.width() > 560.0 {
                            self.split_ratio = ((self.split_ratio * full.width()
                                + div_resp.drag_delta().x)
                                / full.width())
                            .clamp(0.28, 0.72);
                        }
                        ui.painter().line_segment(
                            [
                                egui::Pos2::new(split_x, full.top()),
                                egui::Pos2::new(split_x, full.bottom()),
                            ],
                            Stroke::new(
                                1.0_f32,
                                if div_resp.hovered() || div_resp.dragged() {
                                    p.accent
                                } else {
                                    p.border
                                },
                            ),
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

        // Done with the snapshot for this frame: release the read lock before the rest.
        let paused = snap.paused;
        drop(snap);

        // 5. Profile & Group Editor Modal
        if let ModalOutcome::Applied {
            profiles,
            active_profile_id,
        } = render_profile_modal(ctx, &mut self.profile_modal, &p)
        {
            self.cfg.profiles = profiles;
            self.switch_profile(&active_profile_id);
        }

        // 6. Settings window: changes go to the engine right away and are saved.
        // While a slider is being dragged the file is written once, on release.
        let settings = render_settings_window(
            ctx,
            &mut self.settings_open,
            &mut self.cfg,
            &mut self.updater,
            &p,
        );
        if settings.changed {
            self.engine
                .send(EngineCommand::UpdateSettings(EngineSettings::from_config(
                    &self.cfg,
                )));
            self.settings_unsaved = true;
        }
        match settings.updates {
            UpdatesAction::None => {}
            UpdatesAction::CheckNow => self.updater.check_now(self.cfg.updates.token(), ctx),
            UpdatesAction::Install => self.updater.install(self.cfg.updates.token(), ctx),
            UpdatesAction::OpenPage(url) => ctx.open_url(egui::OpenUrl::new_tab(url)),
        }
        if self.settings_unsaved && !ctx.input(|i| i.pointer.any_down()) {
            self.settings_unsaved = false;
            self.request_persist();
        }

        // At most one config write per frame, however many changes asked for one.
        self.flush_persist();

        // Automatic update checks; once a new build is in place, close the window so that
        // `main` starts it after the config has been saved on exit.
        if let Some(exe) = self.updater.tick(&self.cfg.updates, ctx) {
            crate::update::request_restart(exe);
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }

        // Smooth 60fps telemetry animation when live and focused, a lower rate when the
        // window is in the background, low-power idle when paused. A background DNS
        // resolve also wakes the UI itself when it finishes.
        let focused = ctx.input(|i| i.focused);
        ctx.request_repaint_after(repaint_interval(paused, focused));
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        // Don't lose an alias that was being typed when the window closed.
        if self.alias_edit.commit(&mut self.cfg.annotations) {
            self.alias_edit.take_persist_request();
            self.request_persist();
        }
        if std::mem::take(&mut self.settings_unsaved) {
            self.request_persist();
        }
        self.flush_persist();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{GroupAccent, NetworkGroup};

    fn compiled(id: &str) -> CompiledProfile {
        compile_profile(
            &Profile {
                id: id.into(),
                name: id.into(),
                description: String::new(),
                groups: vec![NetworkGroup {
                    id: "g".into(),
                    name: "G".into(),
                    accent: GroupAccent::Cyan,
                    enabled: true,
                    targets: vec!["1.1.1.1".into()],
                }],
            },
            false,
        )
    }

    #[test]
    fn resolver_delivers_only_the_latest_request() {
        let mut r = ProfileResolver::new();
        assert!(!r.is_pending());
        assert!(r.poll().is_none());

        let first = r.begin();
        let second = r.begin();
        assert!(r.is_pending());
        // The superseded result arrives (even after the current one) and is discarded.
        r.tx.send((second, compiled("second"))).unwrap();
        r.tx.send((first, compiled("first"))).unwrap();
        let got = r.poll().expect("latest result delivered");
        assert_eq!(got.profile_id, "second");
        assert!(!r.is_pending());
        assert!(r.poll().is_none());

        // A late duplicate of an already-delivered id is not delivered again.
        r.tx.send((second, compiled("second-again"))).unwrap();
        assert!(r.poll().is_none());
    }

    #[test]
    fn resolver_cancel_discards_in_flight_result() {
        let mut r = ProfileResolver::new();
        let id = r.begin();
        r.cancel();
        assert!(!r.is_pending());
        r.tx.send((id, compiled("stale"))).unwrap();
        assert!(r.poll().is_none());

        // Nothing arrived yet for a fresh request: still pending.
        let next = r.begin();
        assert!(r.poll().is_none());
        assert!(r.is_pending());
        r.tx.send((next, compiled("fresh"))).unwrap();
        assert_eq!(r.poll().map(|c| c.profile_id), Some("fresh".to_string()));
    }

    #[test]
    fn unresolved_summary_counts_and_quotes_first() {
        assert_eq!(summarize_unresolved(&[]), None);
        let one = vec![(
            "Edge".to_string(),
            "Could not parse or resolve 'nas.lan'".to_string(),
        )];
        assert_eq!(
            summarize_unresolved(&one).unwrap(),
            "1 target issue in 'Edge': Could not parse or resolve 'nas.lan'"
        );
        let two = vec![one[0].clone(), ("LAN".to_string(), "other".to_string())];
        assert_eq!(
            summarize_unresolved(&two).unwrap(),
            "2 target issues; first in 'Edge': Could not parse or resolve 'nas.lan'"
        );
    }

    #[test]
    fn repaint_slows_down_when_unfocused_or_paused() {
        assert_eq!(repaint_interval(false, true), Duration::from_millis(16));
        assert_eq!(repaint_interval(false, false), Duration::from_millis(100));
        assert_eq!(repaint_interval(true, true), Duration::from_millis(250));
        assert_eq!(repaint_interval(true, false), Duration::from_millis(250));
    }

    #[test]
    fn save_blocked_notice_is_rate_limited() {
        let t0 = Instant::now();
        let gap = Duration::from_secs(5);
        assert!(notice_due(None, t0, gap));
        assert!(!notice_due(Some(t0), t0 + Duration::from_secs(1), gap));
        assert!(notice_due(Some(t0), t0 + gap, gap));
    }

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
