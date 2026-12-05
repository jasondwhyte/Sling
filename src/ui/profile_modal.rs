use crate::cidr::{compile_profile, parse_bulk_specs};
use crate::config::detect_primary_lan_ipv4;
use crate::model::{AppConfig, GroupAccent, NetworkGroup, Profile};
use crate::ui::theme::{mono, sans, Palette};
use eframe::egui::{self, CornerRadius, Stroke, Vec2};
use std::collections::HashSet;

#[derive(Default)]
pub struct ProfileEditorState {
    pub open: bool,
    pub selected_idx: usize,
    pub draft_profiles: Vec<Profile>,
    /// Multi-line text buffer per group index for effortless CIDR/IP bulk paste
    pub group_buffers: Vec<String>,
    pub status_msg: Option<String>,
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
        self.sync_buffers_from_selected();
        self.status_msg = None;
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
    issues: Vec<PreviewIssue>,
}

/// One entry of `compile_profile(..).unresolved_specs`, classified for display.
#[derive(Debug, PartialEq)]
struct PreviewIssue {
    group: String,
    message: String,
    /// Looks like a hostname that the preview could not resolve only because DNS is disabled
    /// there; it will be resolved when the profile is applied.
    pending_dns: bool,
}

impl PreviewIssue {
    fn classify(group: String, message: String) -> Self {
        match unresolved_spec_name(&message).filter(|s| looks_like_hostname(s)) {
            Some(host) => Self {
                message: format!("'{}' is a hostname, will be resolved on apply", host),
                group,
                pending_dns: true,
            },
            None => Self {
                group,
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
    // No DNS here: this runs on the UI thread.
    let compiled = compile_profile(&preview_prof, false);
    PreviewSummary {
        targets: compiled.targets.len(),
        wafers: compiled.wafers.len(),
        endpoint_groups: compiled.endpoint_groups.len(),
        issues: compiled
            .unresolved_specs
            .into_iter()
            .map(|(group, msg)| PreviewIssue::classify(group, msg))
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

pub fn render_profile_modal(
    ctx: &egui::Context,
    state: &mut ProfileEditorState,
    p: &Palette,
) -> ModalOutcome {
    if !state.open {
        return ModalOutcome::None;
    }

    let mut outcome = ModalOutcome::None;
    let mut should_close = false;

    egui::Window::new("Manage Profiles & Network Groups")
        .collapsible(false)
        .resizable(true)
        // Wider than the content needs when the screen allows, so long names stay readable.
        .default_width(820.0_f32.min(ctx.screen_rect().width() - 40.0).max(560.0))
        .default_height(520.0)
        .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
        .show(ctx, |ui| {
            ui.horizontal(|ui| {
                // Left rail: profile list
                egui::Frame::new()
                    .fill(p.bg_canvas)
                    .stroke(Stroke::new(1.0_f32, p.border))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(egui::Margin::same(8))
                    .show(ui, |ui| {
                        ui.set_width(175.0);
                        ui.set_min_height(410.0);
                        ui.vertical(|ui| {
                            ui.label(egui::RichText::new("PROFILES").font(mono(9.5)).color(p.text_muted));
                            ui.add_space(6.0);

                            let mut next_idx = state.selected_idx;
                            for (i, prof) in state.draft_profiles.iter().enumerate() {
                                let selected = i == state.selected_idx;
                                let resp = ui.add_sized(
                                    [ui.available_width(), 28.0],
                                    egui::SelectableLabel::new(
                                        selected,
                                        egui::RichText::new(&prof.name).font(sans(12.0)),
                                    ),
                                );
                                if resp.clicked() && i != state.selected_idx {
                                    next_idx = i;
                                }
                            }
                            if next_idx != state.selected_idx {
                                state.commit_buffers_to_selected();
                                state.selected_idx = next_idx;
                                state.sync_buffers_from_selected();
                                state.preview = None;
                            }

                            ui.add_space(10.0);
                            if ui
                                .add_sized(
                                    [ui.available_width(), 26.0],
                                    egui::Button::new("+ New Profile"),
                                )
                                .clicked()
                            {
                                state.commit_buffers_to_selected();
                                let n = next_free_index(
                                    "profile",
                                    state.draft_profiles.iter().map(|pr| pr.id.as_str()),
                                );
                                state.draft_profiles.push(Profile {
                                    id: format!("profile-{}", n),
                                    name: format!("Custom Profile {}", n),
                                    description: String::new(),
                                    groups: vec![NetworkGroup {
                                        id: "group-1".into(),
                                        name: "Subnet A".into(),
                                        accent: GroupAccent::Cyan,
                                        enabled: true,
                                        targets: vec!["192.168.1.0/24".into()],
                                    }],
                                });
                                state.selected_idx = state.draft_profiles.len() - 1;
                                state.sync_buffers_from_selected();
                                state.preview = None;
                            }

                            if state.draft_profiles.len() > 1
                                && ui
                                    .add_sized(
                                        [ui.available_width(), 24.0],
                                        egui::Button::new(
                                            egui::RichText::new("Delete Selected").color(p.crimson),
                                        ),
                                    )
                                    .clicked()
                            {
                                state.draft_profiles.remove(state.selected_idx);
                                state.selected_idx =
                                    state.selected_idx.min(state.draft_profiles.len().saturating_sub(1));
                                state.sync_buffers_from_selected();
                                state.preview = None;
                            }
                        });
                    });

                ui.add_space(8.0);

                // Right pane: selected profile details & groups
                ui.vertical(|ui| {
                    if let Some(prof) = state.draft_profiles.get_mut(state.selected_idx) {
                        // Set whenever an input to the preview changes this frame.
                        let mut preview_dirty = false;

                        ui.horizontal(|ui| {
                            ui.label(egui::RichText::new("Profile Name:").font(sans(11.5)).color(p.text_secondary));
                            // Button on the right; the name field takes the rest of the row.
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if ui.button("+ Add Group").clicked() {
                                    let gnum = prof.groups.len() + 1;
                                    let accent = GroupAccent::ALL[(gnum - 1) % GroupAccent::ALL.len()];
                                    prof.groups.push(NetworkGroup {
                                        id: unique_id("group", prof.groups.iter().map(|g| g.id.as_str())),
                                        name: format!("Network {}", gnum),
                                        accent,
                                        enabled: true,
                                        targets: Vec::new(),
                                    });
                                    state.group_buffers.push(String::new());
                                    preview_dirty = true;
                                }
                                ui.add_sized(
                                    [ui.available_width(), 24.0],
                                    egui::TextEdit::singleline(&mut prof.name).font(sans(12.0)),
                                );
                            });
                        });

                        ui.add_space(4.0);
                        ui.label(
                            egui::RichText::new(
                                "Paste CIDRs (10.0.1.0/24), IP ranges (192.168.1.10-50), IPs with # label, or hostnames — one per line or comma-separated.",
                            )
                            .font(sans(10.5))
                            .color(p.text_muted),
                        );
                        ui.add_space(6.0);

                        let mut remove_group_idx: Option<usize> = None;

                        egui::ScrollArea::vertical()
                            .max_height(335.0)
                            .show(ui, |ui| {
                                let group_count = prof.groups.len();
                                for gi in 0..group_count {
                                    let group = &mut prof.groups[gi];
                                    if gi >= state.group_buffers.len() {
                                        state.group_buffers.push(group.targets.join("\n"));
                                    }
                                    let buf = &mut state.group_buffers[gi];

                                    egui::Frame::new()
                                        .fill(p.bg_elevated)
                                        .stroke(Stroke::new(1.0_f32, p.border))
                                        .corner_radius(CornerRadius::same(8))
                                        .inner_margin(egui::Margin::same(9))
                                        .show(ui, |ui| {
                                            ui.horizontal(|ui| {
                                                if ui.checkbox(&mut group.enabled, "").changed() {
                                                    preview_dirty = true;
                                                }
                                                // Right to left: Remove, + Local LAN, the accent pills, then
                                                // the name field takes whatever width is left.
                                                ui.with_layout(
                                                    egui::Layout::right_to_left(egui::Align::Center),
                                                    |ui| {
                                                        if group_count > 1
                                                            && ui
                                                                .add(
                                                                    egui::Button::new(
                                                                        egui::RichText::new("Remove")
                                                                            .font(sans(10.5))
                                                                            .color(p.crimson),
                                                                    )
                                                                    .frame(false),
                                                                )
                                                                .clicked()
                                                        {
                                                            remove_group_idx = Some(gi);
                                                        }

                                                        if ui
                                                            .add(
                                                                egui::Button::new(
                                                                    egui::RichText::new("+ Local LAN /24")
                                                                        .font(mono(9.5))
                                                                        .color(p.cyan),
                                                                )
                                                                .frame(false),
                                                            )
                                                            .clicked()
                                                        {
                                                            let cidr = match detect_primary_lan_ipv4() {
                                                                Some(ip) => {
                                                                    let o = ip.octets();
                                                                    format!("{}.{}.{}.0/24", o[0], o[1], o[2])
                                                                }
                                                                None => "192.168.1.0/24".to_string(),
                                                            };
                                                            if !buf.is_empty() && !buf.ends_with('\n') {
                                                                buf.push('\n');
                                                            }
                                                            buf.push_str(&cidr);
                                                            preview_dirty = true;
                                                        }

                                                        // Accent color selector pills (reversed: the layout
                                                        // runs right to left).
                                                        ui.spacing_mut().item_spacing.x = 3.0;
                                                        for &acc in GroupAccent::ALL.iter().rev() {
                                                            let c = p.group_color(acc);
                                                            let selected = group.accent == acc;
                                                            let (r, resp) = ui.allocate_exact_size(
                                                                Vec2::splat(18.0),
                                                                egui::Sense::click(),
                                                            );
                                                            ui.painter().circle_filled(r.center(), 5.5, c);
                                                            if selected {
                                                                ui.painter().circle_stroke(
                                                                    r.center(),
                                                                    7.5,
                                                                    Stroke::new(1.4_f32, p.text_primary),
                                                                );
                                                            }
                                                            if resp.clicked() {
                                                                group.accent = acc;
                                                            }
                                                        }
                                                        ui.add_space(6.0);

                                                        // Group names label the preview's issue list.
                                                        if ui
                                                            .add_sized(
                                                                [ui.available_width(), 22.0],
                                                                egui::TextEdit::singleline(&mut group.name)
                                                                    .font(sans(11.5)),
                                                            )
                                                            .changed()
                                                        {
                                                            preview_dirty = true;
                                                        }
                                                    },
                                                );
                                            });

                                            ui.add_space(5.0);
                                            if ui
                                                .add_sized(
                                                    [ui.available_width(), 64.0],
                                                    egui::TextEdit::multiline(buf)
                                                        .font(mono(11.0))
                                                        .hint_text("192.168.1.0/24\n10.10.0.1-50\n1.1.1.1 # Cloudflare"),
                                                )
                                                .changed()
                                            {
                                                preview_dirty = true;
                                            }
                                        });
                                    ui.add_space(8.0);
                                }
                            });

                        if let Some(rm) = remove_group_idx {
                            prof.groups.remove(rm);
                            if rm < state.group_buffers.len() {
                                state.group_buffers.remove(rm);
                            }
                            preview_dirty = true;
                        }

                        // Live target count preview (without DNS), recompiled only on change
                        if preview_dirty || state.preview.is_none() {
                            state.preview = Some(compute_preview(prof, &state.group_buffers));
                        }
                        let Some(preview) = state.preview.as_ref() else {
                            return;
                        };
                        ui.add_space(4.0);
                        ui.horizontal(|ui| {
                            ui.label(
                                egui::RichText::new(format!(
                                    "Preview: {} targets across {} wafers & {} endpoint groups",
                                    preview.targets,
                                    preview.wafers,
                                    preview.endpoint_groups
                                ))
                                .font(mono(10.0))
                                .color(p.text_secondary),
                            );
                            let pending = preview.issues.iter().filter(|i| i.pending_dns).count();
                            let errors = preview.issues.len() - pending;
                            let mut parts = Vec::new();
                            if errors > 0 {
                                parts.push(format!(
                                    "{} invalid {}",
                                    errors,
                                    if errors == 1 { "entry" } else { "entries" }
                                ));
                            }
                            if pending > 0 {
                                parts.push(format!(
                                    "{} {} resolved on apply",
                                    pending,
                                    if pending == 1 { "hostname" } else { "hostnames" }
                                ));
                            }
                            if !parts.is_empty() {
                                ui.label(
                                    egui::RichText::new(format!("({})", parts.join(" · ")))
                                        .font(mono(9.5))
                                        .color(if errors > 0 { p.amber } else { p.text_muted }),
                                );
                            }
                        });
                        if !preview.issues.is_empty() {
                            // Compact list capped to ~3 lines so the modal does not grow.
                            egui::ScrollArea::vertical()
                                .id_salt("profile_preview_issues")
                                .max_height(46.0)
                                .auto_shrink([false, true])
                                .show(ui, |ui| {
                                    ui.spacing_mut().item_spacing.y = 1.0;
                                    // Real errors first, then hostnames awaiting DNS.
                                    let ordered = preview
                                        .issues
                                        .iter()
                                        .filter(|i| !i.pending_dns)
                                        .chain(preview.issues.iter().filter(|i| i.pending_dns));
                                    for issue in ordered {
                                        let (mark, col) = if issue.pending_dns {
                                            ("·", p.text_muted)
                                        } else {
                                            ("!", p.amber)
                                        };
                                        ui.label(
                                            egui::RichText::new(format!(
                                                "{} {}: {}",
                                                mark, issue.group, issue.message
                                            ))
                                            .font(mono(9.5))
                                            .color(col),
                                        );
                                    }
                                });
                        }
                    }
                });
            });

            ui.separator();
            ui.horizontal(|ui| {
                if let Some(msg) = &state.status_msg {
                    ui.label(egui::RichText::new(msg).font(sans(11.0)).color(p.amber));
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .add(
                            egui::Button::new(
                                egui::RichText::new("Apply & Save").font(sans(12.0)).color(p.bg_canvas),
                            )
                            .fill(p.cyan),
                        )
                        .clicked()
                    {
                        state.commit_buffers_to_selected();
                        let active_id = state
                            .draft_profiles
                            .get(state.selected_idx)
                            .map(|pr| pr.id.clone())
                            .unwrap_or_else(|| "starter".to_string());
                        outcome = ModalOutcome::Applied {
                            profiles: state.draft_profiles.clone(),
                            active_profile_id: active_id,
                        };
                        should_close = true;
                    }
                    if ui.button("Cancel").clicked() {
                        should_close = true;
                    }
                });
            });
        });

    if should_close {
        state.open = false;
    }

    outcome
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
        let host = PreviewIssue::classify("LAN".into(), "Could not parse or resolve 'nas.local'".into());
        assert!(host.pending_dns);
        assert!(host.message.contains("nas.local"));
        assert!(host.message.contains("resolved on apply"));

        let bad_ip = PreviewIssue::classify("LAN".into(), "Could not parse or resolve '10.0.0.300'".into());
        assert!(!bad_ip.pending_dns);
        assert_eq!(bad_ip.message, "Could not parse or resolve '10.0.0.300'");

        let too_big = PreviewIssue::classify("LAN".into(), "CIDR '10.0.0.0/8' exceeds 4096 host limit".into());
        assert!(!too_big.pending_dns);
        assert_eq!(too_big.group, "LAN");
    }
}
