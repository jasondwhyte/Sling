use crate::cidr::{compile_profile, parse_bulk_specs};
use crate::config::detect_primary_lan_ipv4;
use crate::model::{AppConfig, GroupAccent, NetworkGroup, Profile};
use crate::ui::theme::{mono, sans, Palette};
use eframe::egui::{self, CornerRadius, Stroke, Vec2};

pub struct ProfileEditorState {
    pub open: bool,
    pub selected_idx: usize,
    pub draft_profiles: Vec<Profile>,
    /// Multi-line text buffer per group index for effortless CIDR/IP bulk paste
    pub group_buffers: Vec<String>,
    pub status_msg: Option<String>,
}

impl Default for ProfileEditorState {
    fn default() -> Self {
        Self {
            open: false,
            selected_idx: 0,
            draft_profiles: Vec::new(),
            group_buffers: Vec::new(),
            status_msg: None,
        }
    }
}

impl ProfileEditorState {
    pub fn open_from(&mut self, cfg: &AppConfig) {
        self.draft_profiles = cfg.profiles.clone();
        self.selected_idx = self
            .draft_profiles
            .iter()
            .position(|pr| pr.id == cfg.active_profile_id)
            .unwrap_or(0);
        self.sync_buffers_from_selected();
        self.status_msg = None;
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
        .default_width(720.0)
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
                                let n = state.draft_profiles.len() + 1;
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
                            }
                        });
                    });

                ui.add_space(8.0);

                // Right pane: selected profile details & groups
                ui.vertical(|ui| {
                    if let Some(prof) = state.draft_profiles.get_mut(state.selected_idx) {
                        ui.horizontal(|ui| {
                            ui.label(egui::RichText::new("Profile Name:").font(sans(11.5)).color(p.text_secondary));
                            ui.add_sized(
                                [220.0, 24.0],
                                egui::TextEdit::singleline(&mut prof.name).font(sans(12.0)),
                            );
                            if ui.button("+ Add Group").clicked() {
                                let gnum = prof.groups.len() + 1;
                                let accent = GroupAccent::ALL[(gnum - 1) % GroupAccent::ALL.len()];
                                prof.groups.push(NetworkGroup {
                                    id: format!("group-{}", gnum),
                                    name: format!("Network {}", gnum),
                                    accent,
                                    enabled: true,
                                    targets: Vec::new(),
                                });
                                state.group_buffers.push(String::new());
                            }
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
                                                ui.checkbox(&mut group.enabled, "");
                                                ui.add_sized(
                                                    [150.0, 22.0],
                                                    egui::TextEdit::singleline(&mut group.name)
                                                        .font(sans(11.5)),
                                                );

                                                // Accent color selector pills
                                                for acc in GroupAccent::ALL {
                                                    let c = p.group_color(acc);
                                                    let selected = group.accent == acc;
                                                    let (r, resp) = ui.allocate_exact_size(
                                                        Vec2::splat(16.0),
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
                                                        }
                                                    },
                                                );
                                            });

                                            ui.add_space(5.0);
                                            ui.add_sized(
                                                [ui.available_width(), 64.0],
                                                egui::TextEdit::multiline(buf)
                                                    .font(mono(11.0))
                                                    .hint_text("192.168.1.0/24\n10.10.0.1-50\n1.1.1.1 # Cloudflare"),
                                            );
                                        });
                                    ui.add_space(8.0);
                                }
                            });

                        if let Some(rm) = remove_group_idx {
                            prof.groups.remove(rm);
                            if rm < state.group_buffers.len() {
                                state.group_buffers.remove(rm);
                            }
                        }

                        // Live target count preview (without DNS blocking during typing)
                        let mut preview_prof = prof.clone();
                        for (g, b) in preview_prof.groups.iter_mut().zip(state.group_buffers.iter()) {
                            g.targets = parse_bulk_specs(b);
                        }
                        let preview = compile_profile(&preview_prof, false);
                        ui.add_space(4.0);
                        ui.horizontal(|ui| {
                            ui.label(
                                egui::RichText::new(format!(
                                    "Preview: {} targets across {} wafers & {} endpoint groups",
                                    preview.targets.len(),
                                    preview.wafers.len(),
                                    preview.endpoint_groups.len()
                                ))
                                .font(mono(10.0))
                                .color(p.text_secondary),
                            );
                            if !preview.unresolved_specs.is_empty() {
                                ui.label(
                                    egui::RichText::new(format!(
                                        "({} hostname/unparsed entries)",
                                        preview.unresolved_specs.len()
                                    ))
                                    .font(mono(9.5))
                                    .color(p.amber),
                                );
                            }
                        });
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
