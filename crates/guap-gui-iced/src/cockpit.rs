//! Cross-platform `iced 0.14` (`wgpu` + `tiny-skia`) 5-zone cockpit host.
//!
//! Renders the identical 5-zone safety-interlocked shell geometry across
//! `FlagshipAppliance` (`guap-iced`) and `StandaloneSuite` (`*2rust-iced`)
//! binaries while sharing pure-Rust state transitions from `guap_table::shell`.

use std::collections::BTreeMap;

use guap_table::{
    ApprovalCardViewModel, ApprovalStatus, DiffKind, ForensicCaseLock, GuapQuery, GuapShellAction, GuapShellMode,
    GuapShellState, InspectorTab, RollbackContract, SuiteWorkbenchHost, UiPolicyPosture,
};
use iced::widget::{button, column, container, row, rule, scrollable, space, stack, text, text_input};
use iced::{Alignment, Background, Border, Color, Element, Font, Length, Task, Theme};

use crate::grid::format_hex_dump;

/// Semantic design tokens defined by the GUAP 5-Zone UI/UX Design System.
#[derive(Debug, Clone, Copy)]
pub struct CockpitPalette {
    pub bg_canvas: Color,
    pub bg_surface: Color,
    pub bg_elevated: Color,
    pub border_subtle: Color,
    pub text_primary: Color,
    pub text_muted: Color,
    pub safety_readonly: Color,
    pub safety_dryrun: Color,
    pub safety_mutating: Color,
    pub accent_focus: Color,
}

impl CockpitPalette {
    /// Dark theme palette (default).
    pub const fn dark() -> Self {
        Self {
            bg_canvas: Color::from_rgb(0.059, 0.071, 0.086),
            bg_surface: Color::from_rgb(0.086, 0.106, 0.133),
            bg_elevated: Color::from_rgb(0.122, 0.149, 0.188),
            border_subtle: Color::from_rgb(0.149, 0.173, 0.212),
            text_primary: Color::from_rgb(0.902, 0.929, 0.953),
            text_muted: Color::from_rgb(0.545, 0.580, 0.620),
            safety_readonly: Color::from_rgb(0.063, 0.725, 0.506),
            safety_dryrun: Color::from_rgb(0.961, 0.620, 0.043),
            safety_mutating: Color::from_rgb(0.937, 0.267, 0.267),
            accent_focus: Color::from_rgb(0.220, 0.545, 0.992),
        }
    }

    /// High-contrast light/RDP theme palette.
    pub const fn light() -> Self {
        Self {
            bg_canvas: Color::from_rgb(0.973, 0.980, 0.988),
            bg_surface: Color::WHITE,
            bg_elevated: Color::from_rgb(0.945, 0.961, 0.976),
            border_subtle: Color::from_rgb(0.796, 0.835, 0.882),
            text_primary: Color::from_rgb(0.059, 0.090, 0.165),
            text_muted: Color::from_rgb(0.278, 0.333, 0.412),
            safety_readonly: Color::from_rgb(0.020, 0.588, 0.412),
            safety_dryrun: Color::from_rgb(0.851, 0.467, 0.024),
            safety_mutating: Color::from_rgb(0.863, 0.149, 0.149),
            accent_focus: Color::from_rgb(0.145, 0.388, 0.922),
        }
    }

    /// Returns the semantic color associated with a `UiPolicyPosture`.
    pub const fn posture_color(self, posture: UiPolicyPosture) -> Color {
        match posture {
            UiPolicyPosture::ReadOnlyOnly => self.safety_readonly,
            UiPolicyPosture::DryRunOnly => self.safety_dryrun,
            UiPolicyPosture::AllowMutating => self.safety_mutating,
        }
    }
}

/// Iced messages for the 5-zone cockpit shell.
#[derive(Debug, Clone)]
pub enum CockpitMessage {
    Action(GuapShellAction),
    QueryInputChanged(String),
    CliInputChanged(String),
    PaletteSearchChanged(String),
    ConfirmTokenChanged { card_id: String, token: String },
    CyclePolicyPosture,
    ToggleForensicSample,
}

/// Reusable `iced 0.14` 5-zone cockpit application parameterized by `SuiteWorkbenchHost`.
pub struct IcedCockpitApp<H: SuiteWorkbenchHost> {
    host: H,
    state: GuapShellState,
    palette_search: String,
    typed_tokens: BTreeMap<String, String>,
}

impl<H: SuiteWorkbenchHost> IcedCockpitApp<H> {
    /// Initializes the cockpit for the given `SuiteWorkbenchHost` and shell mode.
    pub fn new(host: H, mode: GuapShellMode) -> Self {
        let mut state = GuapShellState::new(mode, host.suite_id(), host.default_posture());
        if let Some(first_tool) = host.domain_tree().into_iter().flat_map(|c| c.tools).next() {
            state.selected_tool = first_tool.tool_id;
        }
        let mut app = Self {
            host,
            state,
            palette_search: String::new(),
            typed_tokens: BTreeMap::new(),
        };
        if !app.state.selected_tool.is_empty() {
            let _ = app.refresh_active_tool();
        }
        app
    }

    /// Returns an immutable reference to the shared shell state.
    pub fn state(&self) -> &GuapShellState {
        &self.state
    }

    /// Returns an immutable reference to the mounted suite host.
    pub fn host(&self) -> &H {
        &self.host
    }

    /// Returns the active semantic palette (`dark` or `light`).
    pub fn palette(&self) -> CockpitPalette {
        if self.state.dark_mode {
            CockpitPalette::dark()
        } else {
            CockpitPalette::light()
        }
    }

    /// Returns the `iced::Theme` matching `dark_mode`.
    pub fn theme(&self) -> Theme {
        if self.state.dark_mode {
            Theme::Dark
        } else {
            Theme::Light
        }
    }

    /// Stages a mutating action into the shell's Approval Card drawer.
    pub fn stage_action(&mut self, tool_id: &str, args_json: &str) -> Result<ApprovalCardViewModel, String> {
        let card = self.host.stage_mutating_action(tool_id, args_json)?;
        self.state.approval_cards.push(card.clone());
        Ok(card)
    }

    /// Executes the active read-only tool with the current `GuapQuery` expression.
    pub fn refresh_active_tool(&mut self) -> Result<(), String> {
        let tool_id = self.state.selected_tool.clone();
        if tool_id.is_empty() {
            return Err("No active tool selected".to_string());
        }
        let mut query = GuapQuery::new();
        if !self.state.query_text.trim().is_empty() {
            query.filter_expr = Some(self.state.query_text.clone());
        }
        self.execute_tool(&tool_id, &query)
    }

    fn execute_tool(&mut self, tool_id: &str, query: &GuapQuery) -> Result<(), String> {
        let target = self.state.host_posture.target_kind.clone();
        match self.host.execute_readonly_table(tool_id, query, &target) {
            Ok(mut snapshot) => {
                if snapshot.cli_preview.is_empty() {
                    snapshot.cli_preview = self.host.build_cli_preview(tool_id, query, &target);
                }
                self.state.set_snapshot(snapshot);
                Ok(())
            }
            Err(err) => {
                self.state.status_banner = Some(err.clone());
                Err(err)
            }
        }
    }

    /// Elm MVU update handler for all cockpit messages.
    pub fn update(&mut self, msg: CockpitMessage) -> Task<CockpitMessage> {
        match msg {
            CockpitMessage::Action(action) => match action {
                GuapShellAction::RefreshActiveTool => {
                    let _ = self.refresh_active_tool();
                }
                GuapShellAction::SelectTool { suite, tool_id } => {
                    self.state.dispatch(GuapShellAction::SelectTool { suite, tool_id });
                    let _ = self.refresh_active_tool();
                }
                GuapShellAction::ApplyCliString(raw_cli) => match self.host.parse_cli_into_state(&raw_cli) {
                    Ok((tool_id, query, warnings)) => {
                        self.state.selected_tool = tool_id.clone();
                        self.state.query_text = query.filter_expr.clone().unwrap_or_default();
                        self.state.cli_preview = raw_cli;
                        if !warnings.is_empty() {
                            self.state.status_banner = Some(warnings.join(" | "));
                        }
                        let _ = self.execute_tool(&tool_id, &query);
                    }
                    Err(err) => {
                        self.state.status_banner = Some(format!("CLI parse error: {err}"));
                    }
                },
                other => self.state.dispatch(other),
            },
            CockpitMessage::QueryInputChanged(expr) => {
                self.state.query_text = expr;
                let _ = self.refresh_active_tool();
            }
            CockpitMessage::CliInputChanged(cli) => {
                self.state.cli_preview = cli;
            }
            CockpitMessage::PaletteSearchChanged(search) => {
                self.palette_search = search;
            }
            CockpitMessage::ConfirmTokenChanged { card_id, token } => {
                self.typed_tokens.insert(card_id, token);
            }
            CockpitMessage::CyclePolicyPosture => {
                let next = match self.state.effective_policy() {
                    UiPolicyPosture::ReadOnlyOnly => UiPolicyPosture::DryRunOnly,
                    UiPolicyPosture::DryRunOnly => UiPolicyPosture::AllowMutating,
                    UiPolicyPosture::AllowMutating => UiPolicyPosture::ReadOnlyOnly,
                };
                self.state.dispatch(GuapShellAction::SetPolicyPosture(next));
            }
            CockpitMessage::ToggleForensicSample => {
                if self.state.forensic_lock.as_ref().is_some_and(|l| l.enabled) {
                    self.state.dispatch(GuapShellAction::ToggleForensicCaseLock(None));
                } else {
                    self.state
                        .dispatch(GuapShellAction::ToggleForensicCaseLock(Some(ForensicCaseLock {
                            enabled: true,
                            case_id: "CASE-LOCAL".to_string(),
                            evidence_id: "EV-001".to_string(),
                            examiner: "operator".to_string(),
                            bates_prefix: Some("GUAP-".to_string()),
                        })));
                }
            }
        }
        Task::none()
    }

    /// Renders the 5-zone cockpit layout with optional `FlagshipAppliance` rail/drawer and Command Palette overlay.
    pub fn view(&self) -> Element<'_, CockpitMessage> {
        let palette = self.palette();
        let zone1 = self.view_zone1_posture_bar(palette);
        let zone2 = self.view_zone2_sidebar(palette);
        let zone3 = self.view_zone3_query_cli(palette);
        let zone4 = self.view_zone4_grid(palette);
        let zone5 = self.view_zone5_inspector(palette);
        let footer = self.view_footer(palette);

        let mut center_stack = column![zone3, zone4, zone5]
            .spacing(6)
            .width(Length::Fill)
            .height(Length::Fill);

        if matches!(self.state.mode, GuapShellMode::FlagshipAppliance) && self.state.ai_drawer_open {
            let drawer = self.view_ai_approval_drawer(palette);
            let split = row![center_stack, drawer]
                .spacing(6)
                .width(Length::Fill)
                .height(Length::Fill);
            center_stack = column![split].width(Length::Fill).height(Length::Fill);
        }

        let body = row![zone2, center_stack]
            .spacing(6)
            .width(Length::Fill)
            .height(Length::Fill);

        let root = container(column![zone1, body, footer].spacing(6).padding(6))
            .width(Length::Fill)
            .height(Length::Fill)
            .style(move |_| container::Style {
                background: Some(Background::Color(palette.bg_canvas)),
                text_color: Some(palette.text_primary),
                ..Default::default()
            });

        if self.state.command_palette_open {
            stack![root, self.view_command_palette_overlay(palette)].into()
        } else {
            root.into()
        }
    }

    fn view_zone1_posture_bar(&self, palette: CockpitPalette) -> Element<'_, CockpitMessage> {
        let effective = self.state.effective_policy();
        let posture_color = palette.posture_color(effective);

        let posture_pill = button(text(effective.badge_label()).size(11))
            .on_press(CockpitMessage::CyclePolicyPosture)
            .style(move |_, _| button::Style {
                background: Some(Background::Color(posture_color)),
                text_color: Color::WHITE,
                border: Border::default().rounded(4),
                ..Default::default()
            });

        let priv_label = if self.state.host_posture.is_elevated_admin {
            "Admin • Elevated"
        } else {
            "Standard User"
        };
        let target_label = format!("Target: {}", self.state.host_posture.target_kind.display_label());

        let locker_label = if let Some(lock) = &self.state.forensic_lock {
            format!("Locker: {}", lock.case_id)
        } else {
            "Forensic Locker".to_string()
        };

        let mut bar = row![
            posture_pill,
            text(priv_label).size(11).color(palette.text_muted),
            text(target_label).size(11).color(palette.text_primary),
            button(text(locker_label).size(11))
                .on_press(CockpitMessage::ToggleForensicSample)
                .style(button::secondary),
            space().width(Length::Fill),
            button(text("Command Palette (Ctrl+K)").size(11))
                .on_press(CockpitMessage::Action(GuapShellAction::OpenCommandPalette))
                .style(button::secondary),
            button(text(if self.state.dark_mode { "Light" } else { "Dark" }).size(11))
                .on_press(CockpitMessage::Action(GuapShellAction::ToggleThemeDarkLight))
                .style(button::secondary),
        ]
        .spacing(8)
        .align_y(Alignment::Center);

        if matches!(self.state.mode, GuapShellMode::FlagshipAppliance) {
            let pending = self
                .state
                .approval_cards
                .iter()
                .filter(|c| matches!(c.status, ApprovalStatus::Pending | ApprovalStatus::RefusedReadOnlyLock))
                .count();
            bar = bar.push(
                button(text(format!("AI & Approvals ({pending})")).size(11))
                    .on_press(CockpitMessage::Action(GuapShellAction::ToggleAiApprovalDrawer))
                    .style(button::primary),
            );
        }

        container(bar)
            .height(Length::Fixed(40.0))
            .width(Length::Fill)
            .padding([4, 10])
            .style(surface_style(palette))
            .into()
    }

    fn view_zone2_sidebar(&self, palette: CockpitPalette) -> Element<'_, CockpitMessage> {
        let mut tree_col = column![text(self.host.display_title()).size(13)].spacing(6);
        for cat in self.host.domain_tree() {
            tree_col = tree_col.push(text(cat.label).size(11).color(palette.text_muted));
            for tool in cat.tools {
                let badge = if tool.is_mutating { "[MUT]" } else { "[RO]" };
                let label = format!("{badge} {} ({})", tool.label, tool.target_mode_label);
                let is_active = self.state.selected_tool == tool.tool_id;
                let btn = button(text(label).size(11))
                    .on_press(CockpitMessage::Action(GuapShellAction::SelectTool {
                        suite: self.host.suite_id().to_string(),
                        tool_id: tool.tool_id,
                    }))
                    .width(Length::Fill)
                    .style(if is_active { button::primary } else { button::text });
                tree_col = tree_col.push(btn);
            }
        }

        let tree_box = container(scrollable(tree_col).height(Length::Fill))
            .width(Length::Fixed(224.0))
            .height(Length::Fill)
            .padding(8)
            .style(surface_style(palette));

        if matches!(self.state.mode, GuapShellMode::FlagshipAppliance) {
            let rail = container(
                column![
                    text("GUAP").size(11).font(Font::MONOSPACE),
                    button(text("RB").size(11))
                        .on_press(CockpitMessage::Action(GuapShellAction::RefreshActiveTool))
                        .style(button::secondary),
                    button(text("AP").size(11))
                        .on_press(CockpitMessage::Action(GuapShellAction::ToggleAiApprovalDrawer))
                        .style(button::secondary),
                ]
                .spacing(8)
                .align_x(Alignment::Center),
            )
            .width(Length::Fixed(48.0))
            .height(Length::Fill)
            .padding(6)
            .style(surface_style(palette));

            row![rail, tree_box].spacing(6).height(Length::Fill).into()
        } else {
            tree_box.into()
        }
    }

    fn view_zone3_query_cli(&self, palette: CockpitPalette) -> Element<'_, CockpitMessage> {
        let pin_label = if self.state.pinned_baseline.is_some() {
            "Clear Baseline (Ctrl+B)"
        } else {
            "Pin Baseline (Ctrl+B)"
        };
        let row_count_text = self
            .state
            .current_snapshot
            .as_ref()
            .map(|s| format!("Showing {} of {}", s.data.rows.len(), s.data.total_rows))
            .unwrap_or_else(|| "No snapshot".to_string());

        let query_row = row![
            text("GuapQuery:").size(11).color(palette.text_muted),
            text_input("e.g. pid > 4 && state == \"LISTEN\"", &self.state.query_text)
                .on_input(CockpitMessage::QueryInputChanged)
                .size(12)
                .width(Length::Fill),
            text(row_count_text).size(11).font(Font::MONOSPACE),
            button(text(pin_label).size(11))
                .on_press(CockpitMessage::Action(GuapShellAction::TogglePinBaseline))
                .style(button::secondary),
            button(text("Refresh (F5)").size(11))
                .on_press(CockpitMessage::Action(GuapShellAction::RefreshActiveTool))
                .style(button::secondary),
        ]
        .spacing(6)
        .align_y(Alignment::Center);

        let mut ribbon = column![query_row].spacing(4);
        if self.state.live_cli_bar_open {
            let cli_row = row![
                text("CLI:").size(11).font(Font::MONOSPACE).color(palette.text_muted),
                text_input("Bidirectional CLI / recipe...", &self.state.cli_preview)
                    .on_input(CockpitMessage::CliInputChanged)
                    .on_submit(CockpitMessage::Action(GuapShellAction::ApplyCliString(
                        self.state.cli_preview.clone(),
                    )))
                    .font(Font::MONOSPACE)
                    .size(11)
                    .width(Length::Fill),
                button(text("Apply CLI").size(11))
                    .on_press(CockpitMessage::Action(GuapShellAction::ApplyCliString(
                        self.state.cli_preview.clone(),
                    )))
                    .style(button::secondary),
            ]
            .spacing(6)
            .align_y(Alignment::Center);
            ribbon = ribbon.push(cli_row);
        }

        container(ribbon)
            .width(Length::Fill)
            .padding(6)
            .style(surface_style(palette))
            .into()
    }

    fn view_zone4_grid(&self, palette: CockpitPalette) -> Element<'_, CockpitMessage> {
        let Some(snapshot) = &self.state.current_snapshot else {
            return container(text("Select a tool from Zone 2 to load tabular output.").size(13))
                .width(Length::Fill)
                .height(Length::Fill)
                .padding(12)
                .style(surface_style(palette))
                .into();
        };

        let mut header_row = row![text("Diff").size(11).width(Length::Fixed(56.0))].spacing(6);
        for col in &snapshot.data.schema.columns {
            header_row = header_row.push(text(&col.label).size(11).width(Length::FillPortion(1)));
        }

        let mut rows_col = column![header_row, rule::horizontal(1)].spacing(4);
        for (idx, row_item) in snapshot.data.rows.iter().enumerate() {
            let diff_label = match self.state.row_diff_kind(idx) {
                Some(DiffKind::Added) => "+ADD",
                Some(DiffKind::Removed) => "-REM",
                Some(DiffKind::Modified) => "~MOD",
                Some(DiffKind::Unchanged) | None => " ",
            };
            let mut cells = row![
                text(diff_label)
                    .size(11)
                    .font(Font::MONOSPACE)
                    .width(Length::Fixed(56.0)),
            ]
            .spacing(6)
            .align_y(Alignment::Center);

            for (c_idx, col_def) in snapshot.data.schema.columns.iter().enumerate() {
                let cell_text = row_item
                    .cells
                    .get(c_idx)
                    .map(|c| c.format_human(col_def.col_type))
                    .unwrap_or_default();
                cells = cells.push(
                    text(cell_text)
                        .size(11)
                        .font(Font::MONOSPACE)
                        .width(Length::FillPortion(1)),
                );
            }

            let is_selected = self.state.selected_row == Some(idx);
            let row_btn = button(cells)
                .on_press(CockpitMessage::Action(GuapShellAction::SelectRow(idx)))
                .width(Length::Fill)
                .style(if is_selected { button::primary } else { button::text });
            rows_col = rows_col.push(row_btn);
        }

        container(scrollable(rows_col).height(Length::Fill))
            .width(Length::Fill)
            .height(Length::Fill)
            .padding(8)
            .style(surface_style(palette))
            .into()
    }

    fn view_zone5_inspector(&self, palette: CockpitPalette) -> Element<'_, CockpitMessage> {
        let tabs = row![
            tab_button(
                "Structured JSON",
                InspectorTab::StructuredJson,
                self.state.inspector_tab,
            ),
            tab_button("Hex / Stream", InspectorTab::HexAndStream, self.state.inspector_tab),
            tab_button(
                "Validation & Diff",
                InspectorTab::ValidationAndDiff,
                self.state.inspector_tab,
            ),
            tab_button(
                "Export & Custody",
                InspectorTab::ExportAndCustody,
                self.state.inspector_tab,
            ),
        ]
        .spacing(6);

        let body_text = self.format_inspector_body();
        let content = scrollable(text(body_text).size(11).font(Font::MONOSPACE)).height(Length::Fill);

        container(column![tabs, rule::horizontal(1), content].spacing(6))
            .height(Length::Fixed(210.0))
            .width(Length::Fill)
            .padding(8)
            .style(surface_style(palette))
            .into()
    }

    fn view_ai_approval_drawer(&self, palette: CockpitPalette) -> Element<'_, CockpitMessage> {
        let mut cards_col = column![
            text("Local AI & Approval Cards").size(13),
            text("Loopback 127.0.0.1 • SQLite Approval Gate")
                .size(11)
                .color(palette.text_muted),
        ]
        .spacing(8);

        if self.state.approval_cards.is_empty() {
            cards_col = cards_col.push(text("No staged Approval Cards.").size(11).color(palette.text_muted));
        } else {
            for card in &self.state.approval_cards {
                let status_label = match &card.status {
                    ApprovalStatus::Pending => "PENDING",
                    ApprovalStatus::RefusedReadOnlyLock => "-32003 SAFETY REFUSAL",
                    ApprovalStatus::Executed { can_undo: true, .. } => "EXECUTED (Undo Ready)",
                    ApprovalStatus::Executed { can_undo: false, .. } => "EXECUTED",
                    ApprovalStatus::RolledBack => "ROLLED BACK",
                    ApprovalStatus::Rejected => "REJECTED",
                };

                let mut card_col = column![
                    text(format!("{} / {} [{status_label}]", card.suite, card.tool_name)).size(12),
                    text(&card.cli_preview).size(10).font(Font::MONOSPACE),
                ]
                .spacing(4);

                for line in &card.dry_run_diff_summary {
                    card_col = card_col.push(text(format!("• {line}")).size(11).color(palette.text_muted));
                }

                let card_id = card.card_id.clone();
                let current_token = self.typed_tokens.get(&card_id).cloned().unwrap_or_default();
                if let RollbackContract::IrreversibleConfirmToken { required_token } = &card.rollback {
                    let id_clone = card_id.clone();
                    card_col = card_col.push(
                        text_input(&format!("Type '{required_token}' to confirm"), &current_token)
                            .on_input(move |val| CockpitMessage::ConfirmTokenChanged {
                                card_id: id_clone.clone(),
                                token: val,
                            })
                            .size(11),
                    );
                }

                let mut btn_row = row![
                    button(text("Approve").size(11))
                        .on_press(CockpitMessage::Action(GuapShellAction::ApproveCard {
                            card_id: card_id.clone(),
                            typed_confirmation: (!current_token.is_empty()).then_some(current_token),
                        }))
                        .style(button::primary),
                ]
                .spacing(6);

                if matches!(card.status, ApprovalStatus::Executed { can_undo: true, .. }) {
                    btn_row = btn_row.push(
                        button(text("1-Click Undo").size(11))
                            .on_press(CockpitMessage::Action(GuapShellAction::UndoExecutedCard { card_id }))
                            .style(button::secondary),
                    );
                }
                card_col = card_col.push(btn_row);
                cards_col = cards_col.push(container(card_col).padding(8).style(container::bordered_box));
            }
        }

        container(scrollable(cards_col).height(Length::Fill))
            .width(Length::Fixed(320.0))
            .height(Length::Fill)
            .padding(8)
            .style(surface_style(palette))
            .into()
    }

    fn view_footer(&self, palette: CockpitPalette) -> Element<'_, CockpitMessage> {
        let banner = self
            .state
            .status_banner
            .as_deref()
            .unwrap_or("Ready — Air-Gapped Loopback (127.0.0.1 / ::1)");
        let custody = self
            .state
            .current_snapshot
            .as_ref()
            .and_then(|s| s.custody_root_sha256.as_deref())
            .unwrap_or("none");

        container(
            row![
                text("Air-Gapped (127.0.0.1)").size(11).color(palette.safety_readonly),
                text("|").size(11).color(palette.text_muted),
                text(banner).size(11).color(palette.text_primary),
                space().width(Length::Fill),
                text(format!("Merkle SHA-256: {custody}"))
                    .size(11)
                    .font(Font::MONOSPACE)
                    .color(palette.text_muted),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        )
        .height(Length::Fixed(28.0))
        .width(Length::Fill)
        .padding([3, 10])
        .style(surface_style(palette))
        .into()
    }

    fn view_command_palette_overlay(&self, palette: CockpitPalette) -> Element<'_, CockpitMessage> {
        let needle = self.palette_search.to_ascii_lowercase();
        let mut results = column![
            row![
                text("Command Palette (Ctrl+K)").size(13),
                space().width(Length::Fill),
                button(text("Close").size(11))
                    .on_press(CockpitMessage::Action(GuapShellAction::OpenCommandPalette))
                    .style(button::secondary),
            ]
            .align_y(Alignment::Center),
            text_input("Search tools...", &self.palette_search)
                .on_input(CockpitMessage::PaletteSearchChanged)
                .size(12),
        ]
        .spacing(6);

        for cat in self.host.domain_tree() {
            for tool in cat.tools {
                if needle.is_empty()
                    || tool.tool_id.to_ascii_lowercase().contains(&needle)
                    || tool.label.to_ascii_lowercase().contains(&needle)
                {
                    results = results.push(
                        button(text(format!("{} — {}", tool.tool_id, tool.label)).size(11))
                            .on_press(CockpitMessage::Action(GuapShellAction::SelectTool {
                                suite: self.host.suite_id().to_string(),
                                tool_id: tool.tool_id,
                            }))
                            .width(Length::Fill)
                            .style(button::text),
                    );
                }
            }
        }

        container(
            container(results)
                .width(Length::Fixed(520.0))
                .padding(14)
                .style(move |_| container::Style {
                    background: Some(Background::Color(palette.bg_elevated)),
                    border: Border {
                        color: palette.accent_focus,
                        width: 1.0,
                        radius: 8.0.into(),
                    },
                    ..Default::default()
                }),
        )
        .width(Length::Fill)
        .height(Length::Fill)
        .align_x(Alignment::Center)
        .align_y(Alignment::Start)
        .padding(48)
        .into()
    }

    fn format_inspector_body(&self) -> String {
        let Some(snapshot) = &self.state.current_snapshot else {
            return "No active snapshot selected.".to_string();
        };
        let row_opt = self.state.selected_row.and_then(|idx| snapshot.data.rows.get(idx));
        match self.state.inspector_tab {
            InspectorTab::StructuredJson => match row_opt {
                Some(row) => row
                    .detail_json
                    .as_ref()
                    .and_then(|j| serde_json::to_string_pretty(j).ok())
                    .unwrap_or_else(|| {
                        let pairs: Vec<String> = snapshot
                            .data
                            .schema
                            .columns
                            .iter()
                            .enumerate()
                            .map(|(i, col)| {
                                let val = row.cells.get(i).map(ToString::to_string).unwrap_or_default();
                                format!("  \"{}\": {:?}", col.id, val)
                            })
                            .collect();
                        format!("{{\n{}\n}}", pairs.join(",\n"))
                    }),
                None => "No row selected.".to_string(),
            },
            InspectorTab::HexAndStream => match row_opt.and_then(|r| r.raw_bytes.as_deref()) {
                Some(bytes) if !bytes.is_empty() => format_hex_dump(bytes, 4096),
                _ => "No raw byte payload attached to selected row.".to_string(),
            },
            InspectorTab::ValidationAndDiff => match &self.state.latest_diff {
                Some(diff) => format!(
                    "Pinned Diff Summary: +{} added, -{} removed, ~{} modified, {} unchanged",
                    diff.summary.added, diff.summary.removed, diff.summary.modified, diff.summary.unchanged
                ),
                None => "No baseline pinned. Press Ctrl+B to pin current snapshot for TableTextCompare.".to_string(),
            },
            InspectorTab::ExportAndCustody => format!(
                "7-Format CWE-1236 Exporter Ready (csv, tsv, json, jsonl, html, html-vertical, markdown)\nCustody SHA-256: {}",
                snapshot.custody_root_sha256.as_deref().unwrap_or("pending")
            ),
        }
    }
}

fn tab_button(label: &str, tab: InspectorTab, active: InspectorTab) -> Element<'static, CockpitMessage> {
    button(text(label.to_string()).size(11))
        .on_press(CockpitMessage::Action(GuapShellAction::SwitchInspectorTab(tab)))
        .style(if tab == active {
            button::primary
        } else {
            button::secondary
        })
        .into()
}

fn surface_style(palette: CockpitPalette) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(Background::Color(palette.bg_surface)),
        border: Border {
            color: palette.border_subtle,
            width: 1.0,
            radius: 4.0.into(),
        },
        text_color: Some(palette.text_primary),
        ..Default::default()
    }
}

/// Launches an `iced 0.14` (`wgpu` + `tiny-skia` fallback) 5-zone cockpit window for any `SuiteWorkbenchHost`.
pub fn run_iced_cockpit<H: SuiteWorkbenchHost + 'static>(
    host: H,
    mode: GuapShellMode,
    window_title: impl Into<String>,
) -> iced::Result {
    let title = window_title.into();
    let app_cell = std::sync::Mutex::new(Some(host));

    iced::application(
        move || {
            let h = app_cell
                .lock()
                .expect("cockpit init mutex")
                .take()
                .expect("cockpit initializer called once");
            (IcedCockpitApp::new(h, mode), Task::none())
        },
        IcedCockpitApp::update,
        IcedCockpitApp::view,
    )
    .title(move |_: &IcedCockpitApp<H>| title.clone())
    .theme(IcedCockpitApp::theme)
    .window(iced::window::Settings {
        size: iced::Size::new(1360.0, 840.0),
        min_size: Some(iced::Size::new(1024.0, 700.0)),
        position: iced::window::Position::Centered,
        ..Default::default()
    })
    .run()
}

#[cfg(test)]
mod tests {
    use super::*;
    use guap_table::{
        CellValue, ColumnDef, ColumnType, DomainCategoryNode, DomainToolEntry, Row, TableData, TableSchema,
        TableSnapshot, TargetEnvironment,
    };

    struct MockIcedHost {
        tick: u64,
    }

    impl SuiteWorkbenchHost for MockIcedHost {
        fn suite_id(&self) -> &'static str {
            "fs2rust"
        }

        fn display_title(&self) -> &'static str {
            "fs2rust NTFS & SMART"
        }

        fn default_posture(&self) -> UiPolicyPosture {
            UiPolicyPosture::DryRunOnly
        }

        fn domain_tree(&self) -> Vec<DomainCategoryNode> {
            vec![DomainCategoryNode {
                category_id: "ntfs".to_string(),
                label: "NTFS Artifacts".to_string(),
                tools: vec![DomainToolEntry {
                    tool_id: "ads_scan".to_string(),
                    label: "Alternate Data Streams".to_string(),
                    is_mutating: false,
                    target_mode_label: "Dual".to_string(),
                }],
            }]
        }

        fn execute_readonly_table(
            &self,
            tool_id: &str,
            _query: &GuapQuery,
            _target: &TargetEnvironment,
        ) -> Result<TableSnapshot, String> {
            let schema = TableSchema::new(
                tool_id,
                "ADS Scan",
                vec![
                    ColumnDef::new("path", "Path", ColumnType::Text),
                    ColumnDef::new("stream", "Stream", ColumnType::Text),
                ],
            );
            let rows = if self.tick == 0 {
                vec![Row::new(
                    1,
                    vec![
                        CellValue::Text("C:\\tmp\\file.txt".to_string()),
                        CellValue::Text(":Zone.Identifier".to_string()),
                    ],
                )]
            } else {
                vec![
                    Row::new(
                        1,
                        vec![
                            CellValue::Text("C:\\tmp\\file.txt".to_string()),
                            CellValue::Text(":payload.bin".to_string()),
                        ],
                    ),
                    Row::new(
                        2,
                        vec![
                            CellValue::Text("C:\\tmp\\new.txt".to_string()),
                            CellValue::Text(":hidden".to_string()),
                        ],
                    ),
                ]
            };
            let total = rows.len();
            Ok(TableSnapshot {
                tool_id: tool_id.to_string(),
                data: TableData {
                    schema,
                    rows,
                    total_rows: total,
                },
                cli_preview: format!("fs2rust {tool_id}"),
                custody_root_sha256: Some("deadbeef".to_string()),
            })
        }

        fn build_cli_preview(&self, tool_id: &str, _query: &GuapQuery, _target: &TargetEnvironment) -> String {
            format!("fs2rust {tool_id}")
        }

        fn parse_cli_into_state(&mut self, raw_cli: &str) -> Result<(String, GuapQuery, Vec<String>), String> {
            if raw_cli.trim().is_empty() {
                return Err("empty cli".to_string());
            }
            Ok(("ads_scan".to_string(), GuapQuery::new(), Vec::new()))
        }

        fn stage_mutating_action(&self, tool_id: &str, args_json: &str) -> Result<ApprovalCardViewModel, String> {
            Ok(ApprovalCardViewModel {
                card_id: "iced-card-1".to_string(),
                suite: "fs2rust".to_string(),
                tool_name: tool_id.to_string(),
                cli_preview: format!("fs2rust {tool_id}"),
                json_rpc_args: args_json.to_string(),
                dry_run_diff_summary: vec!["Remove :payload.bin".to_string()],
                validation_warnings: Vec::new(),
                rollback: RollbackContract::ReversibleSnapshot {
                    snapshot_manifest_path: "custody/ads_snap.json".to_string(),
                },
                status: ApprovalStatus::Pending,
            })
        }
    }

    #[test]
    fn iced_cockpit_handles_drawer_theme_baseline_diff_and_forensic_lock() {
        let mut app = IcedCockpitApp::new(MockIcedHost { tick: 0 }, GuapShellMode::FlagshipAppliance);
        assert!(app.state().ai_drawer_open);
        assert_eq!(app.theme(), Theme::Dark);

        let _ = app.update(CockpitMessage::Action(GuapShellAction::ToggleThemeDarkLight));
        assert_eq!(app.theme(), Theme::Light);

        let _ = app.update(CockpitMessage::Action(GuapShellAction::TogglePinBaseline));
        app.host.tick = 1;
        let _ = app.update(CockpitMessage::Action(GuapShellAction::RefreshActiveTool));
        let diff = app.state().latest_diff.as_ref().expect("diff computed");
        assert_eq!(diff.summary.modified, 1);
        assert_eq!(diff.summary.added, 1);

        let card = app.stage_action("ads_delete", "{}").expect("staged");
        let _ = app.update(CockpitMessage::ToggleForensicSample);
        let _ = app.update(CockpitMessage::Action(GuapShellAction::ApproveCard {
            card_id: card.card_id.clone(),
            typed_confirmation: None,
        }));
        assert_eq!(
            app.state().approval_cards[0].status,
            ApprovalStatus::RefusedReadOnlyLock
        );

        let _ = app.update(CockpitMessage::ToggleForensicSample);
        let _ = app.update(CockpitMessage::Action(GuapShellAction::SetPolicyPosture(
            UiPolicyPosture::AllowMutating,
        )));
        let _ = app.update(CockpitMessage::Action(GuapShellAction::ApproveCard {
            card_id: card.card_id,
            typed_confirmation: None,
        }));
        assert!(matches!(
            app.state().approval_cards[0].status,
            ApprovalStatus::Executed { can_undo: true, .. }
        ));
    }

    #[test]
    fn standalone_suite_keeps_ai_drawer_disabled() {
        let mut app = IcedCockpitApp::new(MockIcedHost { tick: 0 }, GuapShellMode::StandaloneSuite);
        assert!(!app.state().ai_drawer_open);
        let _ = app.update(CockpitMessage::Action(GuapShellAction::ToggleAiApprovalDrawer));
        assert!(!app.state().ai_drawer_open);
    }
}
