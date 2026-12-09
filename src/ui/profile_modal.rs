use crate::cidr::{compile_profile, parse_bulk_specs};
use crate::config::detect_primary_lan_ipv4;
use crate::model::{AppConfig, GroupAccent, NetworkGroup, Profile};
use crate::ui::theme::{mono, paint_elided, sans, with_alpha, Palette};
use eframe::egui::{self, CornerRadius, Stroke, Vec2};
use std::collections::HashSet;

#[derive(Default)]
pub struct ProfileEditorState {
    pub open: bool,
    pub selected_idx: usize,
    pub draft_profiles: Vec<Profile>,
    /// Multi-line text buffer per group index for effortless CIDR/IP bulk paste
    pub group_buffers: Vec<String>,
    /// The profile being scanned when the editor was opened.
    active_id: String,
    /// Target count per draft profile for the profile list; the selected profile's comes from
    /// `preview` instead.
    profile_targets: Vec<usize>,
    /// This computer's /24, offered as a one-click target.
    lan_cidr: Option<String>,
    /// A group was just added: bring it into view on the next frame.
    scroll_to_last_group: bool,
    /// Cached target-count preview for the selected profile; `None` means it must be recompiled.
    preview: Option<PreviewSummary>,
}

impl ProfileEditorState {
    pub fn open_from(&mut self, cfg: &AppConfig) {
        self.draft_profiles = cfg.profiles.clone();
        dedupe_ids(&mut self.draft_profiles);
        self.selected_idx = self
            .draft_profiles
            .iter()
            .position(|pr| pr.id == cfg.active_profile_id)
            .unwrap_or(0);
        self.active_id = cfg.active_profile_id.clone();
        self.profile_targets = self.draft_profiles.iter().map(count_targets).collect();
        self.lan_cidr = detect_primary_lan_ipv4().map(|ip| {
            let o = ip.octets();
            format!("{}.{}.{}.0/24", o[0], o[1], o[2])
        });
        self.scroll_to_last_group = false;
        self.sync_buffers_from_selected();
        self.preview = None;
        self.open = true;
    }

    fn sync_buffers_from_selected(&mut self) {
        self.group_buffers.clear();
        if let Some(prof) = self.draft_profiles.get(self.selected_idx) {
            for g in &prof.groups {
                self.group_buffers.push(g.targets.join("\n"));
            }
        }
    }

    fn commit_buffers_to_selected(&mut self) {
        if let Some(prof) = self.draft_profiles.get_mut(self.selected_idx) {
            for (g, buf) in prof.groups.iter_mut().zip(self.group_buffers.iter()) {
                g.targets = parse_bulk_specs(buf);
            }
        }
    }
}

/// Cached result of compiling the selected draft profile (without DNS) for the preview line.
struct PreviewSummary {
    targets: usize,
    wafers: usize,
    endpoint_groups: usize,
    /// Targets contributed by each group of the profile, by group position (0 when disabled).
    per_group_targets: Vec<usize>,
    issues: Vec<PreviewIssue>,
}

impl PreviewSummary {
    fn totals_line(&self) -> String {
        format!(
            "{} · {} · {}",
            plural(self.targets, "target"),
            plural(self.wafers, "wafer"),
            plural(self.endpoint_groups, "endpoint group")
        )
    }

    /// Issue counts for the footer and whether any is a real error (not just pending DNS).
    fn issues_line(&self) -> Option<(String, bool)> {
        let pending = self.issues.iter().filter(|i| i.pending_dns).count();
        let errors = self.issues.len() - pending;
        let mut parts = Vec::new();
        if errors > 0 {
            parts.push(format!("{} invalid {}", errors, if errors == 1 { "entry" } else { "entries" }));
        }
        if pending > 0 {
            parts.push(format!("{} resolved when scanned", plural(pending, "hostname")));
        }
        (!parts.is_empty()).then(|| (parts.join(" · "), errors > 0))
    }
}

/// One entry of `compile_profile(..).unresolved_specs`, classified for display.
#[derive(Debug, PartialEq)]
struct PreviewIssue {
    /// Position of the group the entry belongs to, among all the profile's groups.
    group_idx: usize,
    message: String,
    /// Looks like a hostname that the preview could not resolve only because DNS is disabled
    /// there; it is resolved when the profile is scanned.
    pending_dns: bool,
}

impl PreviewIssue {
    fn classify(group_idx: usize, message: String) -> Self {
        match unresolved_spec_name(&message).filter(|s| looks_like_hostname(s)) {
            Some(host) => Self {
                message: format!("'{}' is a hostname, will be resolved when scanned", host),
                group_idx,
                pending_dns: true,
            },
            None => Self {
                group_idx,
                message,
                pending_dns: false,
            },
        }
    }
}

fn compute_preview(prof: &Profile, buffers: &[String]) -> PreviewSummary {
    let mut preview_prof = prof.clone();
    for (g, b) in preview_prof.groups.iter_mut().zip(buffers.iter()) {
        g.targets = parse_bulk_specs(b);
    }
    // The compiler reports issues by group name, and names need not be unique: compile with
    // each group named after its position so an issue can be traced back to its group.
    for (i, g) in preview_prof.groups.iter_mut().enumerate() {
        g.name = i.to_string();
    }
    // No DNS here: this runs on the UI thread.
    let compiled = compile_profile(&preview_prof, false);
    // Compiled targets number their group among the enabled groups only.
    let enabled_positions: Vec<usize> = (0..preview_prof.groups.len())
        .filter(|&i| preview_prof.groups[i].enabled)
        .collect();
    let mut per_group_targets = vec![0; preview_prof.groups.len()];
    for t in &compiled.targets {
        if let Some(&pos) = enabled_positions.get(t.group_index) {
            per_group_targets[pos] += 1;
        }
    }
    PreviewSummary {
        per_group_targets,
        targets: compiled.targets.len(),
        wafers: compiled.wafers.len(),
        endpoint_groups: compiled.endpoint_groups.len(),
        issues: compiled
            .unresolved_specs
            .into_iter()
            .filter_map(|(group, msg)| Some(PreviewIssue::classify(group.parse().ok()?, msg)))
            .collect(),
    }
}

/// Extract `<spec>` from the cidr parser's "Could not parse or resolve '<spec>'" message.
fn unresolved_spec_name(message: &str) -> Option<&str> {
    message
        .strip_prefix("Could not parse or resolve '")?
        .strip_suffix('\'')
}

/// Conservative RFC 1123 hostname check: dot-separated labels of letters, digits and inner
/// hyphens, containing at least one letter and not ending in an all-numeric label (so
/// malformed IPv4 addresses such as `10.0.0.300` are not mistaken for hostnames).
fn looks_like_hostname(s: &str) -> bool {
    let s = s.strip_suffix('.').unwrap_or(s);
    if s.is_empty() || s.len() > 253 {
        return false;
    }
    let labels_ok = s.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    });
    let last_numeric = s
        .rsplit('.')
        .next()
        .is_some_and(|l| l.chars().all(|c| c.is_ascii_digit()));
    labels_ok && !last_numeric && s.chars().any(|c| c.is_ascii_alphabetic())
}

/// Smallest `n >= count + 1` such that `{prefix}-{n}` is not among `existing`.
fn next_free_index<'a>(prefix: &str, existing: impl IntoIterator<Item = &'a str>) -> usize {
    let taken: HashSet<&str> = existing.into_iter().collect();
    let mut n = taken.len() + 1;
    while taken.contains(format!("{}-{}", prefix, n).as_str()) {
        n += 1;
    }
    n
}

/// A `{prefix}-{n}` id not present in `existing`.
fn unique_id<'a>(prefix: &str, existing: impl IntoIterator<Item = &'a str>) -> String {
    format!("{}-{}", prefix, next_free_index(prefix, existing))
}

/// Give every profile (and every group within a profile) a distinct id, keeping the first
/// occurrence of a duplicated id and re-numbering later ones. Repairs configs saved by
/// earlier versions that could produce duplicates.
fn dedupe_ids(profiles: &mut [Profile]) {
    fn dedupe<T>(items: &mut [T], prefix: &str, id_of: impl Fn(&mut T) -> &mut String) {
        let mut seen: HashSet<String> = HashSet::new();
        for i in 0..items.len() {
            let id = id_of(&mut items[i]).clone();
            if seen.insert(id) {
                continue;
            }
            let all: Vec<String> = items.iter_mut().map(|it| id_of(it).clone()).collect();
            let fresh = unique_id(prefix, all.iter().map(String::as_str));
            *id_of(&mut items[i]) = fresh.clone();
            seen.insert(fresh);
        }
    }
    dedupe(profiles, "profile", |p| &mut p.id);
    for prof in profiles.iter_mut() {
        dedupe(&mut prof.groups, "group", |g| &mut g.id);
    }
}

pub enum ModalOutcome {
    None,
    Applied {
        profiles: Vec<Profile>,
        active_profile_id: String,
    },
}

/// One change to the draft, collected while the window is drawn and applied afterwards.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Edit {
    Select(usize),
    NewProfile,
    DuplicateProfile,
    DeleteProfile,
    AddGroup,
    RemoveGroup(usize),
    /// Swap the group at this index with the one after it.
    SwapGroupWithNext(usize),
}

impl ProfileEditorState {
    fn select(&mut self, idx: usize) {
        self.commit_buffers_to_selected();
        self.refresh_selected_count();
        self.selected_idx = idx.min(self.draft_profiles.len().saturating_sub(1));
        self.sync_buffers_from_selected();
        self.preview = None;
    }

    /// Re-count the selected profile's targets for the profile list before leaving it.
    fn refresh_selected_count(&mut self) {
        self.profile_targets.resize(self.draft_profiles.len(), 0);
        if let Some(prof) = self.draft_profiles.get(self.selected_idx) {
            self.profile_targets[self.selected_idx] = count_targets(prof);
        }
    }

    /// Profile ids a new profile must not take: the drafts', and the active profile's even
    /// after it was deleted here, so a new profile is never mistaken for the one being scanned.
    fn taken_profile_ids(&self) -> impl Iterator<Item = &str> {
        self.draft_profiles
            .iter()
            .map(|pr| pr.id.as_str())
            .chain(std::iter::once(self.active_id.as_str()))
    }

    fn apply_edit(&mut self, edit: Edit) {
        match edit {
            Edit::Select(idx) => {
                if idx != self.selected_idx && idx < self.draft_profiles.len() {
                    self.select(idx);
                }
            }
            Edit::NewProfile => {
                let n = next_free_index("profile", self.taken_profile_ids());
                let prof = Profile {
                    id: format!("profile-{}", n),
                    name: format!("Custom Profile {}", n),
                    description: String::new(),
                    groups: vec![NetworkGroup {
                        id: "group-1".into(),
                        name: "Subnet A".into(),
                        accent: GroupAccent::Cyan,
                        enabled: true,
                        targets: vec![self.lan_cidr_or_default()],
                    }],
                };
                self.profile_targets.push(count_targets(&prof));
                self.draft_profiles.push(prof);
                self.select(self.draft_profiles.len() - 1);
            }
            Edit::DuplicateProfile => {
                self.commit_buffers_to_selected();
                let Some(mut copy) = self.draft_profiles.get(self.selected_idx).cloned() else {
                    return;
                };
                copy.id = unique_id("profile", self.taken_profile_ids());
                copy.name = format!("{} copy", copy.name);
                let at = self.selected_idx + 1;
                self.profile_targets.resize(self.draft_profiles.len(), 0);
                self.profile_targets.insert(at, count_targets(&copy));
                self.draft_profiles.insert(at, copy);
                self.select(at);
            }
            Edit::DeleteProfile => {
                if self.draft_profiles.len() <= 1 || self.selected_idx >= self.draft_profiles.len() {
                    return;
                }
                self.draft_profiles.remove(self.selected_idx);
                if self.selected_idx < self.profile_targets.len() {
                    self.profile_targets.remove(self.selected_idx);
                }
                self.selected_idx = self.selected_idx.min(self.draft_profiles.len() - 1);
                self.sync_buffers_from_selected();
                self.preview = None;
            }
            Edit::AddGroup => {
                let Some(prof) = self.draft_profiles.get_mut(self.selected_idx) else {
                    return;
                };
                let gnum = prof.groups.len() + 1;
                prof.groups.push(NetworkGroup {
                    id: unique_id("group", prof.groups.iter().map(|g| g.id.as_str())),
                    name: format!("Network {}", gnum),
                    accent: GroupAccent::ALL[(gnum - 1) % GroupAccent::ALL.len()],
                    enabled: true,
                    targets: Vec::new(),
                });
                self.group_buffers.push(String::new());
                self.scroll_to_last_group = true;
                self.preview = None;
            }
            Edit::RemoveGroup(gi) => {
                let Some(prof) = self.draft_profiles.get_mut(self.selected_idx) else {
                    return;
                };
                if prof.groups.len() > 1 && gi < prof.groups.len() {
                    prof.groups.remove(gi);
                    if gi < self.group_buffers.len() {
                        self.group_buffers.remove(gi);
                    }
                    self.preview = None;
                }
            }
            Edit::SwapGroupWithNext(gi) => {
                let Some(prof) = self.draft_profiles.get_mut(self.selected_idx) else {
                    return;
                };
                if gi + 1 < prof.groups.len() && gi + 1 < self.group_buffers.len() {
                    prof.groups.swap(gi, gi + 1);
                    self.group_buffers.swap(gi, gi + 1);
                    self.preview = None;
                }
            }
        }
    }

    fn lan_cidr_or_default(&self) -> String {
        self.lan_cidr.clone().unwrap_or_else(|| FALLBACK_LAN_CIDR.to_string())
    }

    /// The profile that is scanned after saving: the selected one when `switch` is set or the
    /// previously active profile was deleted, otherwise the active profile stays.
    fn profile_to_scan(&self, switch: bool) -> String {
        let active_kept = self.draft_profiles.iter().any(|pr| pr.id == self.active_id);
        if !switch && active_kept {
            return self.active_id.clone();
        }
        self.draft_profiles
            .get(self.selected_idx)
            .map(|pr| pr.id.clone())
            .unwrap_or_else(|| "starter".to_string())
    }
}

const FALLBACK_LAN_CIDR: &str = "192.168.1.0/24";
const TARGETS_HINT: &str = "One entry per line, or comma-separated: a CIDR (10.0.1.0/24), a range (192.168.1.10-50), \
                            or an IP or hostname with an optional # label.";

fn count_targets(prof: &Profile) -> usize {
    compile_profile(prof, false).targets.len()
}

/// "1 wafer", "2 wafers".
fn plural(n: usize, noun: &str) -> String {
    format!("{} {}{}", n, noun, if n == 1 { "" } else { "s" })
}

/// Lines the target box shows without scrolling: grows with its content, within limits.
fn target_rows(buf: &str) -> usize {
    (buf.lines().count() + usize::from(buf.ends_with('\n'))).clamp(3, 8)
}

/// Most issues listed under one group before the rest are summed up.
const MAX_ISSUES_PER_GROUP: usize = 4;

pub fn render_profile_modal(
    ctx: &egui::Context,
    state: &mut ProfileEditorState,
    p: &Palette,
) -> ModalOutcome {
    if !state.open {
        return ModalOutcome::None;
    }

    if state.preview.is_none() {
        if let Some(prof) = state.draft_profiles.get(state.selected_idx) {
            state.preview = Some(compute_preview(prof, &state.group_buffers));
        }
    }

    let mut edit: Option<Edit> = None;
    // `Some(switch)` once a save button is clicked.
    let mut save: Option<bool> = None;
    let mut cancel = false;
    let mut preview_dirty = false;
    let scroll_to_last_group = std::mem::take(&mut state.scroll_to_last_group);

    // Sized from the app window so it uses the room there is and never runs off a small one;
    // the 84 leaves room for the title bar and window padding.
    let screen = ctx.screen_rect();
    let size = Vec2::new(
        (screen.width() - 32.0).clamp(480.0, 960.0),
        (screen.height() - 84.0).clamp(260.0, 620.0),
    );
    let rail_w = if size.x < 720.0 { 168.0 } else { 216.0 };

    egui::Window::new("Profiles & Network Groups")
        .collapsible(false)
        .fixed_size(size)
        .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
        .show(ctx, |ui| {
            ui.set_min_size(size);
            let footer_h = 30.0;
            let body_h = (ui.available_height() - footer_h - 16.0).max(120.0);
            let st = &mut *state;
            let selected_idx = st.selected_idx;
            let profile_count = st.draft_profiles.len();
            let selected_is_active = st
                .draft_profiles
                .get(selected_idx)
                .is_some_and(|pr| pr.id == st.active_id);
            let active_kept = st.draft_profiles.iter().any(|pr| pr.id == st.active_id);

            ui.allocate_ui_with_layout(
                Vec2::new(ui.available_width(), body_h),
                egui::Layout::left_to_right(egui::Align::Min),
                |ui| {
                    // Left rail: the profiles.
                    egui::Frame::new()
                        .fill(p.bg_canvas)
                        .stroke(Stroke::new(1.0_f32, p.border))
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(egui::Margin::same(8))
                        .show(ui, |ui| {
                            ui.set_width(rail_w - 18.0);
                            ui.set_height(body_h - 18.0);
                            ui.vertical(|ui| {
                                ui.label(egui::RichText::new("PROFILES").font(mono(9.5)).color(p.text_muted));
                                ui.add_space(2.0);
                                let buttons_h = 26.0 + 24.0 + 3.0 * ui.spacing().item_spacing.y;
                                egui::ScrollArea::vertical()
                                    .id_salt("profile_list")
                                    .max_height((ui.available_height() - buttons_h).max(40.0))
                                    .auto_shrink([false, false])
                                    .show(ui, |ui| {
                                        ui.spacing_mut().item_spacing.y = 3.0;
                                        for (i, prof) in st.draft_profiles.iter().enumerate() {
                                            let selected = i == selected_idx;
                                            let targets = if selected {
                                                st.preview.as_ref().map_or(0, |pv| pv.targets)
                                            } else {
                                                st.profile_targets.get(i).copied().unwrap_or(0)
                                            };
                                            let detail = format!(
                                                "{} · {}",
                                                plural(prof.groups.len(), "group"),
                                                plural(targets, "target")
                                            );
                                            let active = prof.id == st.active_id;
                                            if profile_row(ui, p, &prof.name, &detail, selected, active).clicked() {
                                                edit = Some(Edit::Select(i));
                                            }
                                        }
                                    });

                                if ui
                                    .add_sized([ui.available_width(), 26.0], egui::Button::new("+ New profile"))
                                    .clicked()
                                {
                                    edit = Some(Edit::NewProfile);
                                }
                                ui.horizontal(|ui| {
                                    let half = (ui.available_width() - ui.spacing().item_spacing.x) / 2.0;
                                    if ui
                                        .add_sized(
                                            [half, 24.0],
                                            egui::Button::new(egui::RichText::new("Duplicate").font(sans(11.5))),
                                        )
                                        .on_hover_text("Copy the selected profile")
                                        .clicked()
                                    {
                                        edit = Some(Edit::DuplicateProfile);
                                    }
                                    let delete = egui::Button::new(
                                        egui::RichText::new("Delete").font(sans(11.5)).color(p.crimson),
                                    );
                                    if ui
                                        .add_enabled_ui(profile_count > 1, |ui| ui.add_sized([half, 24.0], delete))
                                        .inner
                                        .on_hover_text("Delete the selected profile")
                                        .on_disabled_hover_text("The last profile cannot be deleted")
                                        .clicked()
                                    {
                                        edit = Some(Edit::DeleteProfile);
                                    }
                                });
                            });
                        });

                    // Right pane: the selected profile and its groups.
                    ui.allocate_ui_with_layout(
                        Vec2::new(ui.available_width(), body_h),
                        egui::Layout::top_down(egui::Align::Min),
                        |ui| {
                            let Some(prof) = st.draft_profiles.get_mut(selected_idx) else {
                                return;
                            };
                            text_row(ui, p, "Name", &mut prof.name, sans(12.5), "Profile name");
                            text_row(
                                ui,
                                p,
                                "Description",
                                &mut prof.description,
                                sans(11.5),
                                "Optional note about this profile",
                            );

                            ui.add_space(6.0);
                            ui.horizontal(|ui| {
                                ui.label(
                                    egui::RichText::new("NETWORK GROUPS").font(mono(9.5)).color(p.text_muted),
                                );
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    if ui.button("+ Add group").clicked() {
                                        edit = Some(Edit::AddGroup);
                                    }
                                });
                            });
                            ui.add(
                                egui::Label::new(
                                    egui::RichText::new(TARGETS_HINT).font(sans(10.5)).color(p.text_muted),
                                )
                                .wrap(),
                            );
                            ui.add_space(2.0);

                            let group_count = prof.groups.len();
                            let lan_cidr = st.lan_cidr.as_deref();
                            let preview = st.preview.as_ref();
                            egui::ScrollArea::vertical()
                                .id_salt("profile_groups")
                                .auto_shrink([false, false])
                                .show(ui, |ui| {
                                    // Keep the cards clear of the floating scroll bar.
                                    ui.set_width(ui.available_width() - 10.0);
                                    for gi in 0..group_count {
                                        let group = &mut prof.groups[gi];
                                        if gi >= st.group_buffers.len() {
                                            st.group_buffers.push(group.targets.join("\n"));
                                        }
                                        let card = GroupCard {
                                            index: gi,
                                            count: group_count,
                                            targets: preview.and_then(|pv| pv.per_group_targets.get(gi).copied()),
                                            issues: preview.map_or(&[][..], |pv| pv.issues.as_slice()),
                                            lan_cidr,
                                        };
                                        let resp = card.show(ui, p, group, &mut st.group_buffers[gi]);
                                        preview_dirty |= resp.changed;
                                        if resp.edit.is_some() {
                                            edit = resp.edit;
                                        }
                                        if scroll_to_last_group && gi + 1 == group_count {
                                            ui.scroll_to_rect(resp.rect, Some(egui::Align::BOTTOM));
                                        }
                                        ui.add_space(4.0);
                                    }
                                });
                        },
                    );
                },
            );

            ui.separator();
            ui.allocate_ui_with_layout(
                Vec2::new(ui.available_width(), footer_h),
                egui::Layout::right_to_left(egui::Align::Center),
                |ui| {
                    let primary = |text: &str| {
                        egui::Button::new(egui::RichText::new(text).font(sans(12.0)).color(p.bg_canvas)).fill(p.cyan)
                    };
                    if selected_is_active {
                        if ui.add(primary("Save")).on_hover_text("Save and rescan this profile").clicked() {
                            save = Some(false);
                        }
                    } else {
                        if ui
                            .add(primary("Save & scan this profile"))
                            .on_hover_text("Save all profiles and switch scanning to the selected one")
                            .clicked()
                        {
                            save = Some(true);
                        }
                        if active_kept
                            && ui
                                .button("Save")
                                .on_hover_text("Save all profiles and keep scanning the active one")
                                .clicked()
                        {
                            save = Some(false);
                        }
                    }
                    if ui.button("Cancel").on_hover_text("Discard changes (Esc)").clicked() {
                        cancel = true;
                    }

                    // Whatever is left of the row: totals for the selected profile.
                    ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                        if let Some(pv) = st.preview.as_ref() {
                            ui.add(
                                egui::Label::new(
                                    egui::RichText::new(pv.totals_line()).font(mono(10.0)).color(p.text_secondary),
                                )
                                .truncate(),
                            );
                            if let Some((text, is_error)) = pv.issues_line() {
                                ui.add(
                                    egui::Label::new(
                                        egui::RichText::new(text)
                                            .font(mono(9.5))
                                            .color(if is_error { p.amber } else { p.text_muted }),
                                    )
                                    .truncate(),
                                );
                            }
                        }
                    });
                },
            );
        });

    if preview_dirty {
        state.preview = None;
        ctx.request_repaint();
    }
    if let Some(edit) = edit {
        state.apply_edit(edit);
        ctx.request_repaint();
    }
    if let Some(switch) = save {
        state.commit_buffers_to_selected();
        state.open = false;
        return ModalOutcome::Applied {
            profiles: state.draft_profiles.clone(),
            active_profile_id: state.profile_to_scan(switch),
        };
    }
    if cancel {
        state.open = false;
    }
    ModalOutcome::None
}

/// One profile in the left rail: name, a line of detail, and a marker on the one being scanned.
fn profile_row(
    ui: &mut egui::Ui,
    p: &Palette,
    name: &str,
    detail: &str,
    selected: bool,
    active: bool,
) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 42.0), egui::Sense::click());
    let resp = resp.on_hover_text(if active {
        format!("{} (being scanned)", name)
    } else {
        name.to_string()
    });
    if !ui.is_rect_visible(rect) {
        return resp;
    }
    let painter = ui.painter();
    if selected {
        painter.rect(
            rect,
            CornerRadius::same(6),
            with_alpha(p.accent, if p.dark { 44 } else { 34 }),
            Stroke::new(1.0_f32, with_alpha(p.accent, 150)),
            egui::StrokeKind::Inside,
        );
    } else if resp.hovered() {
        painter.rect_filled(rect, CornerRadius::same(6), p.bg_hover);
    }
    let mut name_w = rect.width() - 18.0;
    if active {
        let badge = paint_elided(
            painter,
            rect.right_top() + Vec2::new(-9.0, 9.0),
            egui::Align2::RIGHT_TOP,
            "ACTIVE",
            mono(8.5),
            p.emerald,
            60.0,
        );
        name_w -= badge.width() + 6.0;
    }
    let shown = if name.trim().is_empty() { "(unnamed)" } else { name };
    paint_elided(
        painter,
        rect.left_top() + Vec2::new(9.0, 6.0),
        egui::Align2::LEFT_TOP,
        shown,
        sans(12.5),
        if selected { p.text_primary } else { p.text_secondary },
        name_w,
    );
    paint_elided(
        painter,
        rect.left_top() + Vec2::new(9.0, 25.0),
        egui::Align2::LEFT_TOP,
        detail,
        mono(9.0),
        if selected { p.text_secondary } else { p.text_muted },
        rect.width() - 18.0,
    );
    resp
}

/// A labelled single-line field that takes the rest of the row.
fn text_row(ui: &mut egui::Ui, p: &Palette, label: &str, text: &mut String, font: egui::FontId, hint: &str) {
    ui.horizontal(|ui| {
        let (r, _) = ui.allocate_exact_size(Vec2::new(72.0, 24.0), egui::Sense::hover());
        ui.painter().text(
            r.left_center(),
            egui::Align2::LEFT_CENTER,
            label,
            sans(11.5),
            p.text_secondary,
        );
        ui.add_sized(
            [ui.available_width(), 24.0],
            egui::TextEdit::singleline(text).font(font).hint_text(hint),
        );
    });
}

struct GroupCard<'a> {
    index: usize,
    count: usize,
    /// Targets this group contributes, when the preview is current.
    targets: Option<usize>,
    /// Every issue of the profile; the card shows the ones for its own group.
    issues: &'a [PreviewIssue],
    lan_cidr: Option<&'a str>,
}

struct GroupCardResponse {
    rect: egui::Rect,
    /// Something the preview depends on changed.
    changed: bool,
    edit: Option<Edit>,
}

impl GroupCard<'_> {
    fn show(&self, ui: &mut egui::Ui, p: &Palette, group: &mut NetworkGroup, buf: &mut String) -> GroupCardResponse {
        let gi = self.index;
        let mut changed = false;
        let mut edit = None;
        let frame = egui::Frame::new()
            .fill(p.bg_elevated)
            .stroke(Stroke::new(1.0_f32, p.border))
            .corner_radius(CornerRadius::same(8))
            .inner_margin(egui::Margin::same(9))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    if ui
                        .checkbox(&mut group.enabled, egui::RichText::new("Scan").font(sans(11.5)))
                        .on_hover_text("Include this group when the profile is scanned")
                        .changed()
                    {
                        changed = true;
                    }
                    // Right to left: Remove, the move buttons, the colours, then the name field
                    // takes whatever width is left.
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let remove =
                            egui::Button::new(egui::RichText::new("Remove").font(sans(11.0)).color(p.crimson));
                        if ui
                            .add_enabled(self.count > 1, remove)
                            .on_disabled_hover_text("A profile needs at least one group")
                            .clicked()
                        {
                            edit = Some(Edit::RemoveGroup(gi));
                        }
                        ui.spacing_mut().item_spacing.x = 3.0;
                        let small = |text: &str| egui::Button::new(egui::RichText::new(text).font(sans(11.0)));
                        if ui
                            .add_enabled(gi + 1 < self.count, small("⏷"))
                            .on_hover_text("Move down")
                            .clicked()
                        {
                            edit = Some(Edit::SwapGroupWithNext(gi));
                        }
                        if ui.add_enabled(gi > 0, small("⏶")).on_hover_text("Move up").clicked() {
                            edit = Some(Edit::SwapGroupWithNext(gi - 1));
                        }
                        ui.add_space(5.0);

                        // Accent colours (reversed: the layout runs right to left).
                        for &acc in GroupAccent::ALL.iter().rev() {
                            let (r, resp) = ui.allocate_exact_size(Vec2::splat(18.0), egui::Sense::click());
                            ui.painter().circle_filled(r.center(), 5.5, p.group_color(acc));
                            if group.accent == acc {
                                ui.painter()
                                    .circle_stroke(r.center(), 7.5, Stroke::new(1.4_f32, p.text_primary));
                            }
                            if resp.on_hover_text(format!("{:?}", acc)).clicked() {
                                group.accent = acc;
                            }
                        }
                        ui.add_space(5.0);

                                                if ui
                            .add_sized(
                                [ui.available_width(), 22.0],
                                egui::TextEdit::singleline(&mut group.name)
                                    .font(sans(11.5))
                                    .hint_text("Group name"),
                            )
                            .changed()
                        {
                            changed = true;
                        }
                    });
                });

                // A group that is not scanned stays editable but steps back visually.
                if !group.enabled {
                    ui.multiply_opacity(0.55);
                }
                let rows = target_rows(buf);
                if ui
                    .add(
                        egui::TextEdit::multiline(buf)
                            .font(mono(11.0))
                            .desired_width(f32::INFINITY)
                            .desired_rows(rows)
                            .hint_text("192.168.1.0/24\n10.10.0.1-50\n1.1.1.1 # Cloudflare"),
                    )
                    .changed()
                {
                    changed = true;
                }

                ui.horizontal(|ui| {
                    let status = match (group.enabled, self.targets) {
                        (false, _) => "Not scanned".to_string(),
                        (true, Some(n)) => plural(n, "target"),
                        (true, None) => String::new(),
                    };
                    ui.label(egui::RichText::new(status).font(mono(9.5)).color(p.text_secondary));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let cidr = self.lan_cidr.unwrap_or(FALLBACK_LAN_CIDR);
                        if buf.contains(cidr) {
                            return;
                        }
                        let label = match self.lan_cidr {
                            Some(c) => format!("+ Add my LAN ({})", c),
                            None => format!("+ Add {}", cidr),
                        };
                        if ui
                            .add(egui::Button::new(egui::RichText::new(label).font(sans(10.5)).color(p.cyan)))
                            .on_hover_text("Append this computer's local /24 network to the group")
                            .clicked()
                        {
                            if !buf.is_empty() && !buf.ends_with('\n') {
                                buf.push('\n');
                            }
                            buf.push_str(cidr);
                            changed = true;
                        }
                    });
                });

                // Real errors first, then hostnames awaiting DNS.
                let mine = || self.issues.iter().filter(|i| group.enabled && i.group_idx == gi);
                let ordered: Vec<&PreviewIssue> = mine()
                    .filter(|i| !i.pending_dns)
                    .chain(mine().filter(|i| i.pending_dns))
                    .collect();
                ui.spacing_mut().item_spacing.y = 1.0;
                for issue in ordered.iter().take(MAX_ISSUES_PER_GROUP) {
                    let (mark, col) = if issue.pending_dns { ("·", p.text_muted) } else { ("!", p.amber) };
                    ui.add(
                        egui::Label::new(
                            egui::RichText::new(format!("{} {}", mark, issue.message)).font(mono(9.5)).color(col),
                        )
                        .wrap(),
                    );
                }
                if ordered.len() > MAX_ISSUES_PER_GROUP {
                    ui.label(
                        egui::RichText::new(format!("  and {} more", ordered.len() - MAX_ISSUES_PER_GROUP))
                            .font(mono(9.5))
                            .color(p.text_muted),
                    );
                }
            });
        GroupCardResponse {
            rect: frame.response.rect,
            changed,
            edit,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile(id: &str, group_ids: &[&str]) -> Profile {
        Profile {
            id: id.to_string(),
            name: id.to_string(),
            description: String::new(),
            groups: group_ids
                .iter()
                .map(|g| NetworkGroup {
                    id: g.to_string(),
                    name: g.to_string(),
                    accent: GroupAccent::Cyan,
                    enabled: true,
                    targets: Vec::new(),
                })
                .collect(),
        }
    }

    fn editor(profiles: Vec<Profile>, active: &str) -> ProfileEditorState {
        let mut st = ProfileEditorState::default();
        st.open_from(&AppConfig {
            profiles,
            active_profile_id: active.to_string(),
            ..crate::config::build_starter_config()
        });
        st
    }

    #[test]
    fn save_keeps_the_active_profile_unless_asked_to_switch() {
        let mut st = editor(vec![profile("a", &["g"]), profile("b", &["g"])], "a");
        st.apply_edit(Edit::Select(1));
        assert_eq!(st.profile_to_scan(false), "a");
        assert_eq!(st.profile_to_scan(true), "b");
    }

    #[test]
    fn save_scans_the_selected_profile_when_the_active_one_was_deleted() {
        let mut st = editor(vec![profile("a", &["g"]), profile("b", &["g"])], "a");
        st.apply_edit(Edit::DeleteProfile);
        assert_eq!(st.draft_profiles.len(), 1);
        assert_eq!(st.profile_to_scan(false), "b");
        // The last profile cannot be deleted.
        st.apply_edit(Edit::DeleteProfile);
        assert_eq!(st.draft_profiles.len(), 1);
    }

    #[test]
    fn duplicate_copies_unsaved_text_under_a_new_id() {
        let mut st = editor(vec![profile("a", &["g"]), profile("b", &["g"])], "a");
        st.group_buffers[0] = "10.0.0.1\n10.0.0.2".to_string();
        st.apply_edit(Edit::DuplicateProfile);
        assert_eq!(st.selected_idx, 1);
        let ids: Vec<&str> = st.draft_profiles.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(ids, ["a", "profile-3", "b"]);
        assert_eq!(st.draft_profiles[1].name, "a copy");
        assert_eq!(st.draft_profiles[1].groups[0].targets, ["10.0.0.1", "10.0.0.2"]);
        assert_eq!(st.draft_profiles[0].groups[0].targets, ["10.0.0.1", "10.0.0.2"]);
        assert_eq!(st.profile_targets, [2, 2, 0]);
    }

    #[test]
    fn group_edits_keep_text_buffers_in_step() {
        let mut st = editor(vec![profile("a", &["g1", "g2"])], "a");
        st.group_buffers[0] = "10.0.0.1".to_string();
        st.group_buffers[1] = "10.0.0.2".to_string();
        st.apply_edit(Edit::SwapGroupWithNext(0));
        assert_eq!(st.draft_profiles[0].groups[0].id, "g2");
        assert_eq!(st.group_buffers, ["10.0.0.2", "10.0.0.1"]);
        // Out of range: nothing to swap with.
        st.apply_edit(Edit::SwapGroupWithNext(1));
        assert_eq!(st.group_buffers, ["10.0.0.2", "10.0.0.1"]);

        st.apply_edit(Edit::AddGroup);
        assert_eq!(st.draft_profiles[0].groups.len(), 3);
        assert_eq!(st.group_buffers.len(), 3);
        st.apply_edit(Edit::RemoveGroup(0));
        assert_eq!(st.group_buffers, ["10.0.0.1", ""]);
        st.apply_edit(Edit::RemoveGroup(0));
        // The last group cannot be removed.
        st.apply_edit(Edit::RemoveGroup(0));
        assert_eq!(st.draft_profiles[0].groups.len(), 1);
    }

    #[test]
    fn switching_profiles_commits_text_and_recounts() {
        let mut st = editor(vec![profile("a", &["g"]), profile("b", &["g"])], "a");
        st.group_buffers[0] = "10.0.0.0/30".to_string();
        st.apply_edit(Edit::Select(1));
        assert_eq!(st.draft_profiles[0].groups[0].targets, ["10.0.0.0/30"]);
        assert_eq!(st.profile_targets[0], count_targets(&st.draft_profiles[0]));
        assert!(st.profile_targets[0] > 0);
        assert_eq!(st.group_buffers, [""]);
    }

    #[test]
    fn preview_counts_targets_per_group_skipping_disabled_ones() {
        let mut prof = profile("a", &["g1", "g2", "g3"]);
        prof.groups[1].enabled = false;
        let buffers = ["10.0.0.1\n10.0.0.2".to_string(), "10.0.1.1".to_string(), "10.0.2.1".to_string()];
        let pv = compute_preview(&prof, &buffers);
        assert_eq!(pv.per_group_targets, [2, 0, 1]);
        assert_eq!(pv.targets, 3);
        assert_eq!(pv.totals_line(), "3 targets · 0 wafers · 2 endpoint groups");
        assert_eq!(pv.issues_line(), None);
    }

    #[test]
    fn preview_issue_summary() {
        let prof = profile("a", &["g1"]);
        let pv = compute_preview(&prof, &["10.0.0.300\nnas.local".to_string()]);
        assert_eq!(
            pv.issues_line(),
            Some(("1 invalid entry · 1 hostname resolved when scanned".to_string(), true))
        );
    }

    #[test]
    fn target_box_grows_with_its_content() {
        assert_eq!(target_rows(""), 3);
        assert_eq!(target_rows("a\nb\nc\nd"), 4);
        assert_eq!(target_rows("a\nb\nc\nd\n"), 5);
        assert_eq!(target_rows(&"x\n".repeat(40)), 8);
    }

    #[test]
    fn new_profiles_never_reuse_the_deleted_active_profiles_id() {
        let mut st = editor(vec![profile("starter", &["g"]), profile("profile-2", &["g"])], "profile-2");
        st.apply_edit(Edit::DeleteProfile);
        st.apply_edit(Edit::NewProfile);
        assert_eq!(st.draft_profiles[1].id, "profile-3");
        st.apply_edit(Edit::DuplicateProfile);
        assert!(st.draft_profiles.iter().all(|p| p.id != "profile-2"));
        // The active profile is gone, so a plain save scans the selected one.
        st.apply_edit(Edit::Select(0));
        assert_eq!(st.profile_to_scan(false), "starter");
    }

    #[test]
    fn preview_issues_belong_to_one_group_even_when_names_repeat() {
        let mut prof = profile("a", &["g1", "g2", "g3"]);
        for g in &mut prof.groups {
            g.name = "LAN".to_string();
        }
        prof.groups[0].enabled = false;
        let buffers = ["10.0.0.1".to_string(), "10.0.1.1".to_string(), "10.0.2.300".to_string()];
        let pv = compute_preview(&prof, &buffers);
        let groups: Vec<usize> = pv.issues.iter().map(|i| i.group_idx).collect();
        assert_eq!(groups, [2]);
    }

    #[test]
    fn unique_id_uses_count_plus_one_when_free() {
        assert_eq!(unique_id("profile", ["starter", "profile-2"]), "profile-3");
        assert_eq!(unique_id("group", Vec::<&str>::new()), "group-1");
    }

    #[test]
    fn unique_id_skips_ids_left_behind_by_deletion() {
        // Had profile-2 and profile-3, deleted profile-2: len + 1 == 3 is taken.
        assert_eq!(unique_id("profile", ["starter", "profile-3"]), "profile-4");
        assert_eq!(unique_id("group", ["group-2", "group-3", "group-4"]), "group-5");
        assert_eq!(unique_id("group", ["group-2"]), "group-3");
    }

    #[test]
    fn unique_id_never_collides_with_existing() {
        let existing: Vec<String> = (1..=20).map(|n| format!("group-{}", n * 2)).collect();
        let id = unique_id("group", existing.iter().map(String::as_str));
        assert!(!existing.contains(&id));
    }

    #[test]
    fn dedupe_ids_renumbers_later_duplicates_only() {
        let mut profiles = vec![
            profile("starter", &["group-1", "group-1"]),
            profile("profile-2", &["group-1"]),
            profile("profile-2", &["group-1"]),
        ];
        dedupe_ids(&mut profiles);
        let ids: Vec<&str> = profiles.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(ids, ["starter", "profile-2", "profile-3"]);
        let g: Vec<&str> = profiles[0].groups.iter().map(|g| g.id.as_str()).collect();
        assert_eq!(g, ["group-1", "group-2"]);
        assert_eq!(profiles[1].groups[0].id, "group-1");
    }

    #[test]
    fn hostname_detection() {
        assert!(looks_like_hostname("nas.local"));
        assert!(looks_like_hostname("localhost"));
        assert!(looks_like_hostname("my-router"));
        assert!(looks_like_hostname("example.com."));
        assert!(!looks_like_hostname("10.0.0.300"));
        assert!(!looks_like_hostname("10.0.0.0/33"));
        assert!(!looks_like_hostname("192.168.1.10-5"));
        assert!(!looks_like_hostname("-bad.example"));
        assert!(!looks_like_hostname("a..b"));
        assert!(!looks_like_hostname(""));
        assert!(!looks_like_hostname("foo bar"));
    }

    #[test]
    fn preview_issue_classification() {
        let host = PreviewIssue::classify(2, "Could not parse or resolve 'nas.local'".into());
        assert!(host.pending_dns);
        assert!(host.message.contains("nas.local"));
        assert!(host.message.contains("resolved when scanned"));

        let bad_ip = PreviewIssue::classify(2, "Could not parse or resolve '10.0.0.300'".into());
        assert!(!bad_ip.pending_dns);
        assert_eq!(bad_ip.message, "Could not parse or resolve '10.0.0.300'");

        let too_big = PreviewIssue::classify(2, "CIDR '10.0.0.0/8' exceeds 4096 host limit".into());
        assert!(!too_big.pending_dns);
        assert_eq!(too_big.group_idx, 2);
    }
}
