//! Update check and install state for the UI, the header badge, and the Updates section of
//! the Settings window. The network and file work lives in `crate::update` and runs on a
//! background thread; the UI only reads the shared state each frame.

use crate::model::{UpdateSettings, UPDATE_TOKEN_ENV};
use crate::ui::theme::{sans, Palette};
use crate::update::{self, ReleaseInfo};
use eframe::egui::{self, Color32};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// The first automatic check waits a little so it does not compete with startup.
const FIRST_CHECK_DELAY: Duration = Duration::from_secs(5);
/// Automatic checks repeat this often while Sling runs.
const RECHECK_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);
/// Lines of release notes shown in Settings.
const NOTES_PREVIEW_LINES: usize = 8;

#[derive(Debug, Clone, PartialEq)]
pub enum UpdateState {
    /// No check has run yet.
    Unknown,
    Checking,
    UpToDate,
    Available(ReleaseInfo),
    Downloading {
        release: ReleaseInfo,
        done: u64,
        total: u64,
    },
    /// The new build is in place of the old one; Sling restarts on it.
    Installed {
        release: ReleaseInfo,
        exe: PathBuf,
    },
    CheckFailed(String),
    InstallFailed {
        release: ReleaseInfo,
        message: String,
    },
}

impl UpdateState {
    fn busy(&self) -> bool {
        matches!(
            self,
            UpdateState::Checking | UpdateState::Downloading { .. } | UpdateState::Installed { .. }
        )
    }

    /// The release that can be installed right now, if any.
    fn installable(&self) -> Option<&ReleaseInfo> {
        match self {
            UpdateState::Available(r) | UpdateState::InstallFailed { release: r, .. } => Some(r),
            _ => None,
        }
    }
}

/// What the user asked for in the Updates section this frame.
#[derive(Debug, Clone, PartialEq)]
pub enum UpdatesAction {
    None,
    CheckNow,
    Install,
    OpenPage(String),
}

/// Small header button shown while there is something to act on.
pub struct UpdateBadge {
    pub label: String,
    pub hover: String,
    pub color: Color32,
}

/// Whether the automatic check should start now.
fn auto_check_due(
    enabled: bool,
    busy: bool,
    started: Instant,
    last_check: Option<Instant>,
    now: Instant,
) -> bool {
    if !enabled || busy {
        return false;
    }
    match last_check {
        None => now.duration_since(started) >= FIRST_CHECK_DELAY,
        Some(t) => now.duration_since(t) >= RECHECK_INTERVAL,
    }
}

/// The state that a finished check leads to.
fn state_after_check(result: Result<Option<ReleaseInfo>, String>, current_build: u64) -> UpdateState {
    match result {
        Ok(Some(r)) if r.build > current_build => UpdateState::Available(r),
        Ok(_) => UpdateState::UpToDate,
        Err(e) => UpdateState::CheckFailed(e),
    }
}

fn ago(d: Duration) -> String {
    let mins = d.as_secs() / 60;
    match mins {
        0 => "just now".to_string(),
        1..=59 => format!("{} min ago", mins),
        _ => format!("{} h ago", mins / 60),
    }
}

fn percent(done: u64, total: u64) -> u64 {
    (done.min(total) * 100).checked_div(total).unwrap_or(0)
}

/// First `max_lines` non-empty lines of the release notes.
fn notes_preview(notes: &str, max_lines: usize) -> String {
    let lines: Vec<&str> = notes
        .lines()
        .map(str::trim_end)
        .filter(|l| !l.trim().is_empty())
        .collect();
    let mut out = lines
        .iter()
        .take(max_lines)
        .copied()
        .collect::<Vec<_>>()
        .join("\n");
    if lines.len() > max_lines {
        out.push_str("\n…");
    }
    out
}

pub struct Updater {
    state: Arc<Mutex<UpdateState>>,
    started: Instant,
    last_check: Option<Instant>,
    /// Scroll the Settings window to the Updates section on its next frame.
    pub reveal: bool,
    /// The token field changed since it took focus; check again once it loses focus.
    token_edited: bool,
    /// The token field shows its text.
    show_token: bool,
    restart_requested: bool,
}

impl Updater {
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(UpdateState::Unknown)),
            started: Instant::now(),
            last_check: None,
            reveal: false,
            token_edited: false,
            show_token: false,
            restart_requested: false,
        }
    }

    pub fn state(&self) -> UpdateState {
        self.state.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    fn set_state(shared: &Mutex<UpdateState>, state: UpdateState) {
        *shared.lock().unwrap_or_else(PoisonError::into_inner) = state;
    }

    /// Start a check in the background unless one is running (or an install is).
    pub fn check_now(&mut self, token: Option<String>, ctx: &egui::Context) {
        if self.state().busy() {
            return;
        }
        self.last_check = Some(Instant::now());
        Self::set_state(&self.state, UpdateState::Checking);
        let shared = Arc::clone(&self.state);
        let ctx = ctx.clone();
        let spawned = std::thread::Builder::new()
            .name("sling-update-check".into())
            .spawn(move || {
                let result = update::fetch_newest_release(token.as_deref());
                Self::set_state(&shared, state_after_check(result, update::current_build()));
                ctx.request_repaint();
            });
        if let Err(e) = spawned {
            Self::set_state(&self.state, UpdateState::CheckFailed(format!("Could not start the check: {}", e)));
        }
    }

    /// Download and install the available build in the background.
    pub fn install(&mut self, token: Option<String>, ctx: &egui::Context) {
        let Some(release) = self.state().installable().cloned() else {
            return;
        };
        Self::set_state(
            &self.state,
            UpdateState::Downloading {
                release: release.clone(),
                done: 0,
                total: release.asset_size,
            },
        );
        let shared = Arc::clone(&self.state);
        let ctx = ctx.clone();
        let release_for_thread = release.clone();
        let spawned = std::thread::Builder::new()
            .name("sling-update-install".into())
            .spawn(move || {
                let release = release_for_thread;
                let last_pct = std::cell::Cell::new(u64::MAX);
                let progress = |done: u64, total: u64| {
                    let pct = percent(done, total);
                    if pct != last_pct.get() {
                        last_pct.set(pct);
                        Self::set_state(
                            &shared,
                            UpdateState::Downloading {
                                release: release.clone(),
                                done,
                                total,
                            },
                        );
                        ctx.request_repaint();
                    }
                };
                let next = match update::install_release(&release, token.as_deref(), &progress) {
                    Ok(exe) => UpdateState::Installed {
                        release: release.clone(),
                        exe,
                    },
                    Err(message) => UpdateState::InstallFailed {
                        release: release.clone(),
                        message,
                    },
                };
                Self::set_state(&shared, next);
                ctx.request_repaint();
            });
        if let Err(e) = spawned {
            Self::set_state(
                &self.state,
                UpdateState::InstallFailed {
                    release,
                    message: format!("Could not start the download: {}", e),
                },
            );
        }
    }

    /// Once per frame: start the automatic check when it is due. Returns the executable to
    /// restart on, once, after an install has finished.
    pub fn tick(&mut self, settings: &UpdateSettings, ctx: &egui::Context) -> Option<PathBuf> {
        let state = self.state();
        let now = Instant::now();
        if auto_check_due(settings.auto_check, state.busy(), self.started, self.last_check, now) {
            self.check_now(settings.token(), ctx);
        } else if !settings.auto_check && self.last_check.is_none() && !state.busy() {
            // Keep the startup clock current so turning checks on later waits the usual delay.
            self.started = now;
        }
        if let UpdateState::Installed { exe, .. } = state {
            if !self.restart_requested {
                self.restart_requested = true;
                return Some(exe);
            }
        }
        None
    }

    /// Header button while an update is available, downloading or failed to install.
    pub fn header_badge(&self, p: &Palette) -> Option<UpdateBadge> {
        match self.state() {
            UpdateState::Available(r) => Some(UpdateBadge {
                label: "Update".to_string(),
                hover: format!("Build {} is available. Click to review and install it.", r.build),
                color: p.emerald,
            }),
            UpdateState::Downloading { release, done, total } => Some(UpdateBadge {
                label: format!("Updating {}%", percent(done, total)),
                hover: format!("Downloading build {}", release.build),
                color: p.cyan,
            }),
            UpdateState::Installed { release, .. } => Some(UpdateBadge {
                label: "Restarting…".to_string(),
                hover: format!("Build {} is installed; Sling is restarting on it.", release.build),
                color: p.cyan,
            }),
            UpdateState::InstallFailed { release, .. } => Some(UpdateBadge {
                label: "Update failed".to_string(),
                hover: format!("Build {} could not be installed. Click for details.", release.build),
                color: p.crimson,
            }),
            _ => None,
        }
    }

    fn status_line(&self, state: &UpdateState, settings: &UpdateSettings, p: &Palette) -> (String, Color32) {
        match state {
            UpdateState::Unknown if settings.auto_check => ("Not checked yet.".to_string(), p.text_secondary),
            UpdateState::Unknown => ("Automatic checks are off.".to_string(), p.text_secondary),
            UpdateState::Checking => ("Checking GitHub…".to_string(), p.cyan),
            UpdateState::UpToDate => {
                let when = self
                    .last_check
                    .map(|t| format!(" (checked {})", ago(t.elapsed())))
                    .unwrap_or_default();
                (format!("Up to date{}.", when), p.emerald)
            }
            UpdateState::Available(r) => (format!("{} is available.", r.title), p.emerald),
            UpdateState::Downloading { release, done, total } => (
                format!("Downloading build {}… {}%", release.build, percent(*done, *total)),
                p.cyan,
            ),
            UpdateState::Installed { release, .. } => {
                (format!("Build {} installed. Restarting…", release.build), p.cyan)
            }
            UpdateState::CheckFailed(msg) => (msg.clone(), p.amber),
            UpdateState::InstallFailed { message, .. } => (format!("Install failed: {}", message), p.crimson),
        }
    }
}

impl Default for Updater {
    fn default() -> Self {
        Self::new()
    }
}

/// The Updates section of the Settings window.
pub fn render_updates_section(
    ui: &mut egui::Ui,
    updater: &mut Updater,
    settings: &mut UpdateSettings,
    p: &Palette,
) -> UpdatesAction {
    let mut action = UpdatesAction::None;
    let state = updater.state();
    let note = |ui: &mut egui::Ui, text: &str| {
        ui.add(egui::Label::new(egui::RichText::new(text).font(sans(10.5)).color(p.text_muted)).wrap());
    };

    let heading = ui.label(egui::RichText::new("Updates").font(sans(12.5)).strong().color(p.text_primary));
    if std::mem::take(&mut updater.reveal) {
        heading.scroll_to_me(Some(egui::Align::TOP));
    }
    ui.add_space(4.0);
    egui::Grid::new("sling_settings_updates")
        .num_columns(2)
        .spacing([12.0, 6.0])
        .show(ui, |ui| {
            ui.label("This build");
            ui.label(egui::RichText::new(update::version_label()).color(p.text_primary));
            ui.end_row();

            ui.label("Status");
            let (text, color) = updater.status_line(&state, settings, p);
            ui.add(egui::Label::new(egui::RichText::new(text).color(color)).wrap());
            ui.end_row();
        });

    ui.add_space(6.0);
    ui.horizontal_wrapped(|ui| {
        if let Some(r) = state.installable() {
            let label = if matches!(state, UpdateState::InstallFailed { .. }) {
                format!("Retry build {}", r.build)
            } else {
                format!("Install build {} and restart", r.build)
            };
            if ui
                .add(egui::Button::new(egui::RichText::new(label).color(p.emerald)))
                .on_hover_text("Downloads the new build, checks it, replaces this one and restarts Sling")
                .clicked()
            {
                action = UpdatesAction::Install;
            }
            if !r.page_url.is_empty() && ui.button("Release page").clicked() {
                action = UpdatesAction::OpenPage(r.page_url.clone());
            }
        }
        let busy = state.busy();
        if ui
            .add_enabled(!busy, egui::Button::new("Check now"))
            .on_hover_text(format!("Look for a newer build on GitHub ({})", update::REPO))
            .clicked()
        {
            action = UpdatesAction::CheckNow;
        }
    });

    if let Some(r) = state.installable() {
        let preview = notes_preview(&r.notes, NOTES_PREVIEW_LINES);
        if !preview.is_empty() {
            ui.add_space(4.0);
            egui::Frame::new()
                .fill(p.bg_canvas)
                .stroke(egui::Stroke::new(1.0_f32, p.border))
                .corner_radius(egui::CornerRadius::same(5))
                .inner_margin(egui::Margin::same(8))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.add(
                        egui::Label::new(egui::RichText::new(preview).font(sans(10.5)).color(p.text_secondary))
                            .wrap(),
                    );
                });
        }
    }

    ui.add_space(8.0);
    ui.checkbox(&mut settings.auto_check, "Check for updates automatically");
    note(ui, "At startup and every 6 hours. Nothing is installed until you click Install.");

    ui.add_space(8.0);
    ui.label("GitHub token");
    ui.horizontal(|ui| {
        let show_w = 52.0;
        let resp = ui.add_sized(
            [(ui.available_width() - show_w - ui.spacing().item_spacing.x).max(80.0), 22.0],
            egui::TextEdit::singleline(&mut settings.github_token)
                .password(!updater.show_token)
                .hint_text("github_pat_…"),
        );
        if resp.changed() {
            updater.token_edited = true;
        }
        if resp.lost_focus() && std::mem::take(&mut updater.token_edited) {
            action = UpdatesAction::CheckNow;
        }
        let toggle = if updater.show_token { "Hide" } else { "Show" };
        if ui.add_sized([show_w, 22.0], egui::Button::new(toggle)).clicked() {
            updater.show_token = !updater.show_token;
        }
    });
    note(
        ui,
        &format!(
            "Optional. Needed only if {} is private: a fine-grained token with read-only access \
             to Contents on that repository. It is saved in Sling's config file; leave it empty \
             to use the {} environment variable instead.",
            update::REPO,
            UPDATE_TOKEN_ENV
        ),
    );
    action
}

#[cfg(test)]
mod tests {
    use super::*;

    fn release(build: u64) -> ReleaseInfo {
        ReleaseInfo {
            build,
            title: format!("Sling 0.1.0 (build {})", build),
            notes: String::new(),
            page_url: String::new(),
            asset_url: String::new(),
            asset_size: 10,
            sha256: Some([0; 32]),
        }
    }

    #[test]
    fn first_check_waits_then_repeats_every_interval() {
        let t0 = Instant::now();
        assert!(!auto_check_due(true, false, t0, None, t0));
        assert!(auto_check_due(true, false, t0, None, t0 + FIRST_CHECK_DELAY));
        assert!(!auto_check_due(false, false, t0, None, t0 + FIRST_CHECK_DELAY));
        assert!(!auto_check_due(true, true, t0, None, t0 + FIRST_CHECK_DELAY));
        let last = t0 + FIRST_CHECK_DELAY;
        assert!(!auto_check_due(true, false, t0, Some(last), last + Duration::from_secs(60)));
        assert!(auto_check_due(true, false, t0, Some(last), last + RECHECK_INTERVAL));
    }

    #[test]
    fn only_a_newer_build_is_offered() {
        assert_eq!(state_after_check(Ok(Some(release(58))), 57), UpdateState::Available(release(58)));
        assert_eq!(state_after_check(Ok(Some(release(57))), 57), UpdateState::UpToDate);
        assert_eq!(state_after_check(Ok(Some(release(40))), 57), UpdateState::UpToDate);
        assert_eq!(state_after_check(Ok(None), 57), UpdateState::UpToDate);
        // Local builds (0) are offered any published build.
        assert_eq!(state_after_check(Ok(Some(release(1))), 0), UpdateState::Available(release(1)));
        assert_eq!(
            state_after_check(Err("x".into()), 57),
            UpdateState::CheckFailed("x".into())
        );
    }

    #[test]
    fn busy_states_block_new_work_and_failed_installs_can_retry() {
        assert!(UpdateState::Checking.busy());
        assert!(UpdateState::Downloading { release: release(2), done: 0, total: 10 }.busy());
        assert!(!UpdateState::UpToDate.busy());
        assert!(UpdateState::UpToDate.installable().is_none());
        let failed = UpdateState::InstallFailed { release: release(3), message: "x".into() };
        assert_eq!(failed.installable().map(|r| r.build), Some(3));
    }

    #[test]
    fn progress_and_age_read_naturally() {
        assert_eq!(percent(0, 0), 0);
        assert_eq!(percent(5, 10), 50);
        assert_eq!(percent(20, 10), 100);
        assert_eq!(ago(Duration::from_secs(30)), "just now");
        assert_eq!(ago(Duration::from_secs(5 * 60)), "5 min ago");
        assert_eq!(ago(Duration::from_secs(3 * 3600 + 100)), "3 h ago");
    }

    #[test]
    fn notes_preview_skips_blank_lines_and_truncates() {
        let notes = "## Changes\n\n- one\n- two\n\n- three\n";
        assert_eq!(notes_preview(notes, 8), "## Changes\n- one\n- two\n- three");
        assert_eq!(notes_preview(notes, 2), "## Changes\n- one\n…");
        assert_eq!(notes_preview("", 3), "");
    }
}
