//! Cross-platform `iced 0.14` (`tiny-skia` software rendering) 5-zone cockpit host.
//!
//! Renders the identical 5-zone safety-interlocked shell geometry across
//! `FlagshipAppliance` (`guap-iced`) and `StandaloneSuite` (`*2rust-iced`)
//! binaries while sharing pure-Rust state transitions from `guap_table::shell`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use guap_export::{CustodyManifest, ExportFormat, ExportOptions, is_inside_root, write_table_export};
use guap_table::{
    ApprovalCardViewModel, ApprovalStatus, CellValue, ColumnType, DiffKind, EvidenceMountStatus, ForensicCaseLock,
    GuapQuery, GuapShellAction, GuapShellMode, GuapShellState, InspectorTab, PivotEntity, RollbackContract, Row,
    SuiteWorkbenchHost, TableSchema, TargetEnvironment, UiPolicyPosture,
};
use iced::widget::{button, column, container, row, rule, scrollable, space, stack, text, text_input};
use iced::{Alignment, Background, Border, Color, Element, Font, Length, Task, Theme};

use crate::grid::format_hex_dump;

/// Descriptor for one of the six deterministic Flagship Runbook Dashboard cards.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunbookCardSpec {
    pub id: &'static str,
    pub title: &'static str,
    pub domain: &'static str,
    pub summary: &'static str,
}

/// The six deterministic read-only Flagship Runbooks rendered on the home dashboard.
pub const FLAGSHIP_RUNBOOKS: [RunbookCardSpec; 6] = [
    RunbookCardSpec {
        id: "health_and_security_posture",
        title: "Health & Security Posture",
        domain: "security",
        summary: "Audits Defender/WSC posture, critical services, drivers, and volume health.",
    },
    RunbookCardSpec {
        id: "slowdown_and_startup_triage",
        title: "Slowdown & Startup Triage",
        domain: "system",
        summary: "Identifies heavy processes, startup autoruns, scheduled tasks, and disk I/O.",
    },
    RunbookCardSpec {
        id: "crash_and_event_postmortem",
        title: "Crash & Event Postmortem",
        domain: "forensics",
        summary: "Correlates WER crash records, minidumps, boot events, and Prefetch artifacts.",
    },
    RunbookCardSpec {
        id: "storage_and_backup_audit",
        title: "Storage & Backup Audit",
        domain: "storage",
        summary: "Inspects mounted volumes, SMART health, NTFS streams, and backup readiness.",
    },
    RunbookCardSpec {
        id: "network_and_lan_triage",
        title: "Network & LAN Triage",
        domain: "network",
        summary: "Checks listening TCP/UDP sockets, routes, DNS cache, and LAN neighbors.",
    },
    RunbookCardSpec {
        id: "mail_browser_device_rescue",
        title: "Mail, Browser & Device Rescue",
        domain: "rescue",
        summary: "Audits browser profiles, PST/mailbox readiness, and connected Android devices.",
    },
];

/// Canonical 6 meta-tool trace chips displayed in the Flagship AI & Approval Drawer.
pub const AI_META_TOOLS: [&str; 6] = [
    "guap_host_summary",
    "guap_run_runbook",
    "guap_find_tools",
    "guap_call_readonly",
    "guap_stage_fix",
    "guap_manage_schedule",
];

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
    ToggleRunbookDashboard,
    RunRunbook(String),
    DiagnoseRunbookWithAi(String),
    ClickMetaToolChip(String),
    ExportTable(ExportFormat),
}

/// Reusable `iced 0.14` 5-zone cockpit application parameterized by `SuiteWorkbenchHost`.
pub struct IcedCockpitApp<H: SuiteWorkbenchHost> {
    host: H,
    state: GuapShellState,
    palette_search: String,
    typed_tokens: BTreeMap<String, String>,
    runbook_dashboard_open: bool,
    active_meta_tool_chip: Option<String>,
    export_dir: Option<PathBuf>,
    last_export_manifest: Option<CustodyManifest>,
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
            runbook_dashboard_open: matches!(mode, GuapShellMode::FlagshipAppliance),
            active_meta_tool_chip: None,
            export_dir: None,
            last_export_manifest: None,
        };
        if !app.state.selected_tool.is_empty() {
            let _ = app.refresh_active_tool();
        }
        app
    }

    /// Sets an explicit export directory (primarily for deterministic headless tests).
    pub fn with_export_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.export_dir = Some(dir.into());
        self
    }

    /// Returns whether the Flagship 6-card Runbook Dashboard is currently displayed in Zone 4.
    pub fn is_runbook_dashboard_open(&self) -> bool {
        self.runbook_dashboard_open
    }

    /// Returns the most recently clicked meta-tool trace chip in the AI drawer, if any.
    pub fn active_meta_tool_chip(&self) -> Option<&str> {
        self.active_meta_tool_chip.as_deref()
    }

    /// Returns the last [`CustodyManifest`] produced by Zone 5 export.
    pub fn last_export_manifest(&self) -> Option<&CustodyManifest> {
        self.last_export_manifest.as_ref()
    }

    /// Returns an immutable reference to the shared shell state.
    pub fn state(&self) -> &GuapShellState {
        &self.state
    }

    /// Returns an immutable reference to the mounted suite host.
    pub fn host(&self) -> &H {
        &self.host
    }

    fn profile_badge_label(&self) -> String {
        format!("Profile: {}", self.state.host_posture.profile_label())
    }

    fn mount_badge_label(&self) -> String {
        format!("Mount: {}", self.state.host_posture.mount_status().badge_label())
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

    /// Computes the inline cross-suite `TriggerCrossSuitePivot` action for a given row index.
    pub fn row_pivot_action(&self, row_idx: usize) -> Option<GuapShellAction> {
        let snapshot = self.state.current_snapshot.as_ref()?;
        let row = snapshot.data.rows.get(row_idx)?;
        infer_row_pivot(&snapshot.data.schema, row).map(|(target_suite, target_tool, entity)| {
            GuapShellAction::TriggerCrossSuitePivot {
                target_suite,
                target_tool,
                entity,
            }
        })
    }

    /// Elm MVU update handler for all cockpit messages.
    pub fn update(&mut self, msg: CockpitMessage) -> Task<CockpitMessage> {
        match msg {
            CockpitMessage::Action(action) => match action {
                GuapShellAction::RefreshActiveTool => {
                    let _ = self.refresh_active_tool();
                }
                GuapShellAction::SelectTool { suite, tool_id } => {
                    self.runbook_dashboard_open = false;
                    self.state.dispatch(GuapShellAction::SelectTool { suite, tool_id });
                    let _ = self.refresh_active_tool();
                }
                GuapShellAction::TriggerCrossSuitePivot {
                    target_suite,
                    target_tool,
                    entity,
                } => {
                    self.runbook_dashboard_open = false;
                    self.state.dispatch(GuapShellAction::TriggerCrossSuitePivot {
                        target_suite,
                        target_tool,
                        entity,
                    });
                }
                GuapShellAction::ApplyCliString(raw_cli) => match self.host.parse_cli_into_state(&raw_cli) {
                    Ok((tool_id, query, warnings)) => {
                        self.runbook_dashboard_open = false;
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
                GuapShellAction::ApproveCard {
                    card_id,
                    typed_confirmation,
                } => {
                    self.handle_approve_card_action(card_id, typed_confirmation);
                }
                GuapShellAction::UndoExecutedCard { card_id } => {
                    self.handle_undo_card_action(card_id);
                }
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
            CockpitMessage::ToggleRunbookDashboard => {
                self.runbook_dashboard_open = !self.runbook_dashboard_open;
            }
            CockpitMessage::RunRunbook(runbook_id) => {
                self.runbook_dashboard_open = false;
                self.state.selected_tool = format!("runbook:{runbook_id}");
                if self.refresh_active_tool().is_ok() {
                    self.state.status_banner =
                        Some(format!("Runbook '{runbook_id}' executed — inspect results in Zone 4"));
                }
            }
            CockpitMessage::DiagnoseRunbookWithAi(runbook_id) => {
                if matches!(self.state.mode, GuapShellMode::FlagshipAppliance) {
                    self.state.ai_drawer_open = true;
                }
                self.active_meta_tool_chip = Some("guap_run_runbook".to_string());
                self.state.status_banner = Some(format!(
                    "Local AI (127.0.0.1) seeded with the runbook digest for '{runbook_id}'"
                ));
            }
            CockpitMessage::ClickMetaToolChip(chip) => {
                self.active_meta_tool_chip = Some(chip.clone());
                self.runbook_dashboard_open = false;
                if !self.state.selected_tool.is_empty() {
                    let _ = self.refresh_active_tool();
                }
                self.state.status_banner = Some(format!(
                    "Loaded meta-tool trace '{chip}' into Zone 4 for human verification"
                ));
            }
            CockpitMessage::ExportTable(fmt) => {
                self.handle_export(fmt);
            }
        }
        Task::none()
    }

    fn handle_approve_card_action(&mut self, card_id: String, typed_confirmation: Option<String>) {
        let Some(idx) = self.state.approval_cards.iter().position(|c| c.card_id == card_id) else {
            self.state.dispatch(GuapShellAction::ApproveCard {
                card_id,
                typed_confirmation,
            });
            return;
        };

        if !matches!(
            self.state.approval_cards[idx].status,
            ApprovalStatus::Pending | ApprovalStatus::RefusedReadOnlyLock
        ) {
            self.state.dispatch(GuapShellAction::ApproveCard {
                card_id,
                typed_confirmation,
            });
            return;
        }

        if !self.state.effective_policy().is_mutating_allowed() {
            self.state.dispatch(GuapShellAction::ApproveCard {
                card_id,
                typed_confirmation,
            });
            return;
        }

        if let RollbackContract::IrreversibleConfirmToken { required_token } = &self.state.approval_cards[idx].rollback
        {
            let provided = typed_confirmation.as_deref().unwrap_or_default().trim();
            if provided != required_token {
                self.state.dispatch(GuapShellAction::ApproveCard {
                    card_id,
                    typed_confirmation,
                });
                return;
            }
        }

        match self.host.approve_mutating_card(&card_id, "iced-operator") {
            Some(Ok(updated)) => {
                if matches!(updated.status, ApprovalStatus::Executed { .. }) {
                    self.typed_tokens.remove(&card_id);
                }
                self.state.status_banner = Some(approval_card_banner(&updated));
                self.state.approval_cards[idx] = updated;
            }
            Some(Err(err)) => {
                self.state.status_banner = Some(format!("Approval execution failed for {card_id}: {err}"));
            }
            None => {
                self.state.dispatch(GuapShellAction::ApproveCard {
                    card_id: card_id.clone(),
                    typed_confirmation,
                });
                if matches!(self.state.approval_cards[idx].status, ApprovalStatus::Executed { .. }) {
                    self.typed_tokens.remove(&card_id);
                }
            }
        }
    }

    fn handle_undo_card_action(&mut self, card_id: String) {
        if !self.state.effective_policy().is_mutating_allowed() {
            self.state.dispatch(GuapShellAction::UndoExecutedCard { card_id });
            return;
        }
        let Some(idx) = self.state.approval_cards.iter().position(|c| c.card_id == card_id) else {
            self.state.dispatch(GuapShellAction::UndoExecutedCard { card_id });
            return;
        };
        if !matches!(
            self.state.approval_cards[idx].status,
            ApprovalStatus::Executed { can_undo: true, .. }
        ) {
            self.state.dispatch(GuapShellAction::UndoExecutedCard { card_id });
            return;
        }

        match self.host.undo_executed_card(&card_id, "iced-operator") {
            Some(Ok(updated)) => {
                self.state.status_banner = Some(undo_card_banner(&updated));
                self.state.approval_cards[idx] = updated;
            }
            Some(Err(err)) => {
                self.state.status_banner = Some(format!("Rollback failed for {card_id}: {err}"));
            }
            None => {
                self.state.dispatch(GuapShellAction::UndoExecutedCard { card_id });
            }
        }
    }

    fn handle_export(&mut self, fmt: ExportFormat) {
        let Some(snapshot) = self.state.current_snapshot.as_ref() else {
            self.state.status_banner = Some("No active snapshot to export".to_string());
            return;
        };

        let safe_stem = guap_table::sanitize_export_filename_stem(&snapshot.tool_id);
        let default_name = format!("{safe_stem}.{}", fmt.extension());
        let target_path = if let Some(dir) = &self.export_dir {
            dir.join(&default_name)
        } else {
            match rfd::FileDialog::new().set_file_name(&default_name).save_file() {
                Some(path) => path,
                None => {
                    self.state.status_banner = Some("Export cancelled".to_string());
                    return;
                }
            }
        };

        if let TargetEnvironment::UsbForensics { evidence_root, .. } = &self.state.host_posture.target_kind
            && !evidence_root.is_empty()
            && is_inside_root(&target_path, Path::new(evidence_root))
        {
            self.state.status_banner =
                Some("-32003 SAFETY REFUSAL: Cannot export inside protected evidence_root".to_string());
            return;
        }

        match write_table_export(&snapshot.data, &target_path, fmt, &ExportOptions::default()) {
            Ok(manifest) => {
                let row_count = snapshot.data.rows.len();
                let root_hex = manifest.merkle_root_sha256.clone();
                if let Some(active) = self.state.current_snapshot.as_mut() {
                    active.custody_root_sha256 = Some(root_hex.clone());
                }
                self.state.status_banner = Some(format!(
                    "Exported {} ({row_count} rows) -> {} [SHA-256: {}...]",
                    fmt,
                    target_path.display(),
                    &root_hex[..12.min(root_hex.len())]
                ));
                self.last_export_manifest = Some(manifest);
            }
            Err(err) => {
                self.state.status_banner = Some(format!("Export failed: {err}"));
            }
        }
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
        let profile_label = self.profile_badge_label();
        let mount_status = self.state.host_posture.mount_status();
        let mount_label = self.mount_badge_label();
        let mount_color = match mount_status {
            EvidenceMountStatus::ReadOnlyVerified => palette.safety_readonly,
            EvidenceMountStatus::Writable => palette.safety_mutating,
            EvidenceMountStatus::Unverified => palette.safety_dryrun,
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
            text(profile_label).size(11).color(palette.accent_focus),
            text(mount_label).size(11).color(mount_color),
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
            let rb_label = if self.runbook_dashboard_open {
                "Table Grid"
            } else {
                "Runbooks (6)"
            };
            bar = bar.push(
                button(text(rb_label).size(11))
                    .on_press(CockpitMessage::ToggleRunbookDashboard)
                    .style(if self.runbook_dashboard_open {
                        button::primary
                    } else {
                        button::secondary
                    }),
            );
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
                        .on_press(CockpitMessage::ToggleRunbookDashboard)
                        .style(if self.runbook_dashboard_open {
                            button::primary
                        } else {
                            button::secondary
                        }),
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
        if self.runbook_dashboard_open {
            return self.view_runbook_dashboard(palette);
        }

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
        header_row = header_row.push(text("Pivot").size(11).width(Length::Fixed(64.0)));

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

            let mut row_line = row![row_btn].spacing(4).align_y(Alignment::Center);
            if let Some(pivot_action) = self.row_pivot_action(idx) {
                row_line = row_line.push(
                    button(text("Pivot").size(10))
                        .on_press(CockpitMessage::Action(pivot_action))
                        .width(Length::Fixed(64.0))
                        .style(button::secondary),
                );
            }
            rows_col = rows_col.push(row_line);
        }

        container(scrollable(rows_col).height(Length::Fill))
            .width(Length::Fill)
            .height(Length::Fill)
            .padding(8)
            .style(surface_style(palette))
            .into()
    }

    fn view_runbook_dashboard(&self, palette: CockpitPalette) -> Element<'_, CockpitMessage> {
        let header = row![
            text("Flagship Deterministic Runbook Triage (6)").size(13),
            space().width(Length::Fill),
            button(text("Open Table Grid").size(11))
                .on_press(CockpitMessage::ToggleRunbookDashboard)
                .style(button::secondary),
        ]
        .align_y(Alignment::Center);

        let mut grid_rows = column![header, rule::horizontal(1)].spacing(8);
        for pair in FLAGSHIP_RUNBOOKS.chunks(3) {
            let mut card_row = row![].spacing(8).width(Length::Fill);
            for rb in pair {
                let rb_id_run = rb.id.to_string();
                let rb_id_ai = rb.id.to_string();
                let card = container(
                    column![
                        row![
                            text(rb.title).size(12),
                            space().width(Length::Fill),
                            text("read-only").size(10).color(palette.safety_readonly),
                        ]
                        .align_y(Alignment::Center),
                        text(format!("Domain: {}", rb.domain))
                            .size(10)
                            .color(palette.text_muted),
                        text(rb.summary).size(11).color(palette.text_muted),
                        row![
                            button(text("Run").size(10))
                                .on_press(CockpitMessage::RunRunbook(rb_id_run))
                                .style(button::primary),
                            button(text("Diagnose with Local AI").size(10))
                                .on_press(CockpitMessage::DiagnoseRunbookWithAi(rb_id_ai))
                                .style(button::secondary),
                        ]
                        .spacing(6),
                    ]
                    .spacing(6),
                )
                .padding(10)
                .width(Length::FillPortion(1))
                .style(surface_style(palette));
                card_row = card_row.push(card);
            }
            grid_rows = grid_rows.push(card_row);
        }

        container(scrollable(grid_rows).height(Length::Fill))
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

        let mut inspector_col = column![tabs, rule::horizontal(1)].spacing(6);
        if self.state.inspector_tab == InspectorTab::ExportAndCustody {
            let formats = [
                ("CSV", ExportFormat::Csv),
                ("TSV", ExportFormat::Tsv),
                ("JSON", ExportFormat::Json),
                ("JSONL", ExportFormat::Jsonl),
                ("HTML", ExportFormat::Html),
                ("HTML-V", ExportFormat::HtmlVertical),
                ("Markdown", ExportFormat::Markdown),
            ];
            let mut export_row = row![text("Export:").size(11).color(palette.text_muted)]
                .spacing(6)
                .align_y(Alignment::Center);
            for (label, fmt) in formats {
                export_row = export_row.push(
                    button(text(label).size(10))
                        .on_press(CockpitMessage::ExportTable(fmt))
                        .style(button::secondary),
                );
            }
            inspector_col = inspector_col.push(export_row);
        }
        inspector_col = inspector_col.push(content);

        container(inspector_col)
            .height(Length::Fixed(210.0))
            .width(Length::Fill)
            .padding(8)
            .style(surface_style(palette))
            .into()
    }

    fn view_ai_approval_drawer(&self, palette: CockpitPalette) -> Element<'_, CockpitMessage> {
        let mut chip_rows = column![text("Meta-Tool Trace Chips").size(11).color(palette.text_muted)].spacing(4);
        for chunk in AI_META_TOOLS.chunks(2) {
            let mut chip_row = row![].spacing(4);
            for chip in chunk {
                let is_active = self.active_meta_tool_chip.as_deref() == Some(*chip);
                chip_row = chip_row.push(
                    button(text(*chip).size(10).font(Font::MONOSPACE))
                        .on_press(CockpitMessage::ClickMetaToolChip((*chip).to_string()))
                        .width(Length::FillPortion(1))
                        .style(if is_active { button::primary } else { button::secondary }),
                );
            }
            chip_rows = chip_rows.push(chip_row);
        }

        let mut cards_col = column![
            text("Local AI & Approval Cards").size(13),
            text("Loopback 127.0.0.1 • SQLite Approval Gate")
                .size(11)
                .color(palette.text_muted),
            chip_rows,
            rule::horizontal(1),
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
                    ApprovalStatus::Stale => "STALE",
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
                let is_approvable = matches!(
                    card.status,
                    ApprovalStatus::Pending | ApprovalStatus::RefusedReadOnlyLock
                );
                if is_approvable && let RollbackContract::IrreversibleConfirmToken { required_token } = &card.rollback {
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

                let can_undo = matches!(card.status, ApprovalStatus::Executed { can_undo: true, .. });
                let mut btn_row = row![].spacing(6);
                if is_approvable {
                    btn_row = btn_row.push(
                        button(text("Approve").size(11))
                            .on_press(CockpitMessage::Action(GuapShellAction::ApproveCard {
                                card_id: card_id.clone(),
                                typed_confirmation: (!current_token.is_empty()).then_some(current_token),
                            }))
                            .style(button::primary),
                    );
                }

                if can_undo {
                    btn_row = btn_row.push(
                        button(text("1-Click Undo").size(11))
                            .on_press(CockpitMessage::Action(GuapShellAction::UndoExecutedCard { card_id }))
                            .style(button::secondary),
                    );
                }
                if is_approvable || can_undo {
                    card_col = card_col.push(btn_row);
                }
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

fn infer_row_pivot(schema: &TableSchema, row: &Row) -> Option<(String, String, PivotEntity)> {
    for (idx, col) in schema.columns.iter().enumerate() {
        let Some(cell) = row.cells.get(idx) else {
            continue;
        };
        if matches!(cell, CellValue::Null) {
            continue;
        }
        let id_lower = col.id.to_ascii_lowercase();
        let val = cell.format_human(col.col_type);
        if val.trim().is_empty() {
            continue;
        }

        if col.col_type == ColumnType::IpAddr || id_lower.contains("ip") || id_lower.contains("remote_addr") {
            return Some((
                "net2rust".to_string(),
                "osint_lookup".to_string(),
                PivotEntity::IpAddr(val),
            ));
        }
        if id_lower == "pid"
            && let Ok(pid) = val.trim().parse::<u32>()
        {
            return Some((
                "sys2rust".to_string(),
                "process_handles".to_string(),
                PivotEntity::Pid(pid),
            ));
        }
        if id_lower.contains("sha256") {
            return Some((
                "fs2rust".to_string(),
                "hash_match".to_string(),
                PivotEntity::Sha256(val),
            ));
        }
        if id_lower.contains("path") || id_lower.contains("file") {
            return Some((
                "fs2rust".to_string(),
                "hash_file".to_string(),
                PivotEntity::FilePath(val),
            ));
        }
        if id_lower.contains("reg") || id_lower.contains("hive") {
            return Some((
                "forensics2rust".to_string(),
                "hive_key_inspect".to_string(),
                PivotEntity::RegistryKey(val),
            ));
        }
        if id_lower.contains("url") || id_lower.contains("domain") || id_lower.contains("host") {
            return Some((
                "chrome2rust".to_string(),
                "history_search".to_string(),
                PivotEntity::DomainOrUrl(val),
            ));
        }
        if id_lower.contains("process") || id_lower == "name" {
            return Some((
                "sys2rust".to_string(),
                "process_handles".to_string(),
                PivotEntity::ProcessName(val),
            ));
        }
    }

    // Fallback to first non-empty cell as a ProcessName pivot
    for (idx, col) in schema.columns.iter().enumerate() {
        if let Some(cell) = row.cells.get(idx)
            && !matches!(cell, CellValue::Null)
        {
            let val = cell.format_human(col.col_type);
            if !val.trim().is_empty() {
                return Some((
                    "sys2rust".to_string(),
                    "process_handles".to_string(),
                    PivotEntity::ProcessName(val),
                ));
            }
        }
    }
    None
}

fn approval_card_banner(card: &ApprovalCardViewModel) -> String {
    match &card.status {
        ApprovalStatus::Executed {
            custody_root_sha256,
            can_undo: true,
        } => {
            let short: String = custody_root_sha256.chars().take(12).collect();
            format!(
                "Executed reversible card {} (1-Click Undo ready, custody {short})",
                card.card_id
            )
        }
        ApprovalStatus::Executed {
            custody_root_sha256,
            can_undo: false,
        } => {
            let short: String = custody_root_sha256.chars().take(12).collect();
            format!("Executed irreversible card {} (custody {short})", card.card_id)
        }
        ApprovalStatus::RefusedReadOnlyLock => {
            "-32003 SAFETY REFUSAL: Approval blocked while ReadOnlyOnly or DryRunOnly posture is active".to_string()
        }
        ApprovalStatus::RolledBack => format!("Rolled back card {} via CustodyManifest", card.card_id),
        ApprovalStatus::Pending => format!("Approval Card {} remains pending", card.card_id),
        ApprovalStatus::Rejected => format!("Approval Card {} rejected", card.card_id),
        ApprovalStatus::Stale => format!("Approval Card {} is stale and must be re-previewed", card.card_id),
    }
}

fn undo_card_banner(card: &ApprovalCardViewModel) -> String {
    match &card.status {
        ApprovalStatus::RolledBack => format!("Rolled back card {} via CustodyManifest", card.card_id),
        ApprovalStatus::RefusedReadOnlyLock => {
            "-32003 SAFETY REFUSAL: Rollback blocked while ReadOnlyOnly or DryRunOnly posture is active".to_string()
        }
        _ => format!("Updated card {} rollback status", card.card_id),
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

/// Launches an `iced 0.14` (`tiny-skia` software rendering) 5-zone cockpit window for any `SuiteWorkbenchHost`.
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
        assert!(!app.is_runbook_dashboard_open());
        let _ = app.update(CockpitMessage::Action(GuapShellAction::ToggleAiApprovalDrawer));
        assert!(!app.state().ai_drawer_open);
    }

    #[test]
    fn flagship_runbook_dashboard_meta_chips_7format_export_and_inline_pivot() {
        let tmp = tempfile::tempdir().unwrap();
        let mut app =
            IcedCockpitApp::new(MockIcedHost { tick: 0 }, GuapShellMode::FlagshipAppliance).with_export_dir(tmp.path());

        // 1. Flagship starts on 6-card Runbook Dashboard and toggles cleanly
        assert!(app.is_runbook_dashboard_open());
        assert_eq!(FLAGSHIP_RUNBOOKS.len(), 6);
        let _ = app.update(CockpitMessage::ToggleRunbookDashboard);
        assert!(!app.is_runbook_dashboard_open());
        let _ = app.update(CockpitMessage::ToggleRunbookDashboard);
        assert!(app.is_runbook_dashboard_open());

        // 2. Clicking a meta-tool trace chip switches to Zone 4 table & records chip
        assert_eq!(AI_META_TOOLS.len(), 6);
        let _ = app.update(CockpitMessage::ClickMetaToolChip("guap_call_readonly".to_string()));
        assert!(!app.is_runbook_dashboard_open());
        assert_eq!(app.active_meta_tool_chip(), Some("guap_call_readonly"));

        // 3. Real 7-format export triggers in Zone 5 write artifact + .custody.json sidecar
        let _ = app.update(CockpitMessage::Action(GuapShellAction::OpenExportPanel));
        assert_eq!(app.state().inspector_tab, InspectorTab::ExportAndCustody);
        for fmt in [
            ExportFormat::Csv,
            ExportFormat::Tsv,
            ExportFormat::Json,
            ExportFormat::Jsonl,
            ExportFormat::Html,
            ExportFormat::HtmlVertical,
            ExportFormat::Markdown,
        ] {
            let _ = app.update(CockpitMessage::ExportTable(fmt));
            let manifest = app.last_export_manifest().expect("manifest produced");
            guap_export::verify_custody_manifest_strict(manifest).expect("valid custody manifest");
            let out_file = tmp.path().join(format!("ads_scan.{}", fmt.extension()));
            assert!(out_file.is_file(), "expected exported file for {fmt}");
            assert!(
                guap_export::custody_sidecar_path(&out_file).is_file(),
                "expected .custody.json sidecar for {fmt}"
            );
        }

        // 4. Inline Pivot button per row emits TriggerCrossSuitePivot and updates shell state
        let pivot = app.row_pivot_action(0).expect("pivot action for row 0");
        assert!(matches!(
            pivot,
            GuapShellAction::TriggerCrossSuitePivot {
                ref target_suite,
                ref target_tool,
                entity: PivotEntity::FilePath(ref p),
            } if target_suite == "fs2rust" && target_tool == "hash_file" && p.contains("file.txt")
        ));
        let _ = app.update(CockpitMessage::Action(pivot));
        assert_eq!(app.state().selected_suite, "fs2rust");
        assert_eq!(app.state().selected_tool, "hash_file");
        assert!(app.state().query_text.contains("path contains"));

        // 5. UsbForensics refuses export into nested nonexistent subdirs inside evidence_root
        let ev_root = tmp.path().join("usb_ev");
        std::fs::create_dir_all(&ev_root).unwrap();
        let nested_ev = ev_root.join("nested").join("deep");
        let mut ev_app =
            IcedCockpitApp::new(MockIcedHost { tick: 0 }, GuapShellMode::FlagshipAppliance).with_export_dir(&nested_ev);
        ev_app.state.host_posture.target_kind = TargetEnvironment::UsbForensics {
            evidence_root: ev_root.to_string_lossy().into_owned(),
            custody_dir: tmp.path().join("custody").to_string_lossy().into_owned(),
        };
        let _ = ev_app.update(CockpitMessage::ExportTable(ExportFormat::Csv));
        assert!(ev_app.last_export_manifest().is_none());
        assert!(
            ev_app
                .state()
                .status_banner
                .as_deref()
                .is_some_and(|s| s.contains("-32003 SAFETY REFUSAL"))
        );
        assert!(!nested_ev.exists());
    }

    struct DelegatingMockIcedHost {
        approve_calls: std::sync::Mutex<Vec<(String, String)>>,
        undo_calls: std::sync::Mutex<Vec<(String, String)>>,
        approve_result: std::sync::Mutex<Option<Result<ApprovalCardViewModel, String>>>,
        undo_result: std::sync::Mutex<Option<Result<ApprovalCardViewModel, String>>>,
    }

    impl DelegatingMockIcedHost {
        fn new() -> Self {
            Self {
                approve_calls: std::sync::Mutex::new(Vec::new()),
                undo_calls: std::sync::Mutex::new(Vec::new()),
                approve_result: std::sync::Mutex::new(None),
                undo_result: std::sync::Mutex::new(None),
            }
        }
    }

    impl SuiteWorkbenchHost for DelegatingMockIcedHost {
        fn suite_id(&self) -> &'static str {
            "fs2rust"
        }

        fn display_title(&self) -> &'static str {
            "fs2rust"
        }

        fn default_posture(&self) -> UiPolicyPosture {
            UiPolicyPosture::AllowMutating
        }

        fn domain_tree(&self) -> Vec<DomainCategoryNode> {
            Vec::new()
        }

        fn execute_readonly_table(
            &self,
            _tool_id: &str,
            _query: &GuapQuery,
            _target: &TargetEnvironment,
        ) -> Result<TableSnapshot, String> {
            Err("unused".to_string())
        }

        fn build_cli_preview(&self, tool_id: &str, _query: &GuapQuery, _target: &TargetEnvironment) -> String {
            format!("fs2rust {tool_id}")
        }

        fn parse_cli_into_state(&mut self, _raw_cli: &str) -> Result<(String, GuapQuery, Vec<String>), String> {
            Err("unused".to_string())
        }

        fn stage_mutating_action(&self, tool_id: &str, args_json: &str) -> Result<ApprovalCardViewModel, String> {
            Ok(ApprovalCardViewModel {
                card_id: "iced-delegated".to_string(),
                suite: "fs2rust".to_string(),
                tool_name: tool_id.to_string(),
                cli_preview: format!("fs2rust {tool_id}"),
                json_rpc_args: args_json.to_string(),
                dry_run_diff_summary: vec!["preview".to_string()],
                validation_warnings: Vec::new(),
                rollback: RollbackContract::IrreversibleConfirmToken {
                    required_token: "TOKEN99".to_string(),
                },
                status: ApprovalStatus::Pending,
            })
        }

        fn approve_mutating_card(&self, card_id: &str, actor: &str) -> Option<Result<ApprovalCardViewModel, String>> {
            self.approve_calls
                .lock()
                .unwrap()
                .push((card_id.to_string(), actor.to_string()));
            self.approve_result.lock().unwrap().clone()
        }

        fn undo_executed_card(&self, card_id: &str, actor: &str) -> Option<Result<ApprovalCardViewModel, String>> {
            self.undo_calls
                .lock()
                .unwrap()
                .push((card_id.to_string(), actor.to_string()));
            self.undo_result.lock().unwrap().clone()
        }
    }

    #[test]
    fn iced_cockpit_enforces_preconditions_token_cleanup_and_host_delegation() {
        let mut app = IcedCockpitApp::new(DelegatingMockIcedHost::new(), GuapShellMode::FlagshipAppliance);
        let card = app.stage_action("ads_delete", "{}").expect("staged");

        // Record typed token in app state
        let _ = app.update(CockpitMessage::ConfirmTokenChanged {
            card_id: card.card_id.clone(),
            token: "WRONG".to_string(),
        });

        // 1. Forensic lock blocks approval without calling host & keeps typed token
        let _ = app.update(CockpitMessage::ToggleForensicSample);
        let _ = app.update(CockpitMessage::Action(GuapShellAction::ApproveCard {
            card_id: card.card_id.clone(),
            typed_confirmation: Some("TOKEN99".to_string()),
        }));
        assert!(app.host().approve_calls.lock().unwrap().is_empty());
        assert_eq!(
            app.state().approval_cards[0].status,
            ApprovalStatus::RefusedReadOnlyLock
        );
        assert_eq!(app.typed_tokens.get(&card.card_id).map(String::as_str), Some("WRONG"));

        // 2. Release lock, arm AllowMutating, wrong token never calls host & preserves RefusedReadOnlyLock + typed token
        let _ = app.update(CockpitMessage::ToggleForensicSample);
        let _ = app.update(CockpitMessage::Action(GuapShellAction::SetPolicyPosture(
            UiPolicyPosture::AllowMutating,
        )));
        let _ = app.update(CockpitMessage::Action(GuapShellAction::ApproveCard {
            card_id: card.card_id.clone(),
            typed_confirmation: Some("WRONG".to_string()),
        }));
        assert!(app.host().approve_calls.lock().unwrap().is_empty());
        assert_eq!(
            app.state().approval_cards[0].status,
            ApprovalStatus::RefusedReadOnlyLock
        );
        assert!(
            app.state()
                .status_banner
                .as_deref()
                .is_some_and(|s| s.contains("Confirmation mismatch"))
        );
        assert_eq!(app.typed_tokens.get(&card.card_id).map(String::as_str), Some("WRONG"));

        // 3. Host error keeps prior status & typed token
        let _ = app.update(CockpitMessage::ConfirmTokenChanged {
            card_id: card.card_id.clone(),
            token: "TOKEN99".to_string(),
        });
        *app.host().approve_result.lock().unwrap() = Some(Err("timeout".to_string()));
        let _ = app.update(CockpitMessage::Action(GuapShellAction::ApproveCard {
            card_id: card.card_id.clone(),
            typed_confirmation: Some("TOKEN99".to_string()),
        }));
        assert_eq!(
            app.host().approve_calls.lock().unwrap().as_slice(),
            &[("iced-delegated".to_string(), "iced-operator".to_string())]
        );
        assert_eq!(app.typed_tokens.get(&card.card_id).map(String::as_str), Some("TOKEN99"));

        // 4. Host success transitions to Executed and removes typed_tokens entry
        let mut executed = card.clone();
        executed.status = ApprovalStatus::Executed {
            custody_root_sha256: "fedcba9876543210".to_string(),
            can_undo: true,
        };
        *app.host().approve_result.lock().unwrap() = Some(Ok(executed.clone()));
        let _ = app.update(CockpitMessage::Action(GuapShellAction::ApproveCard {
            card_id: card.card_id.clone(),
            typed_confirmation: Some("TOKEN99".to_string()),
        }));
        assert_eq!(app.state().approval_cards[0].status, executed.status);
        assert!(!app.typed_tokens.contains_key(&card.card_id));

        // 5. Undo blocked under DryRunOnly without calling host
        let _ = app.update(CockpitMessage::Action(GuapShellAction::SetPolicyPosture(
            UiPolicyPosture::DryRunOnly,
        )));
        let _ = app.update(CockpitMessage::Action(GuapShellAction::UndoExecutedCard {
            card_id: card.card_id.clone(),
        }));
        assert!(app.host().undo_calls.lock().unwrap().is_empty());
        assert_eq!(app.state().approval_cards[0].status, executed.status);

        // 6. Undo under AllowMutating calls host with iced-operator and updates on Ok
        let _ = app.update(CockpitMessage::Action(GuapShellAction::SetPolicyPosture(
            UiPolicyPosture::AllowMutating,
        )));
        let mut rolled = executed;
        rolled.status = ApprovalStatus::RolledBack;
        *app.host().undo_result.lock().unwrap() = Some(Ok(rolled));
        let _ = app.update(CockpitMessage::Action(GuapShellAction::UndoExecutedCard {
            card_id: card.card_id,
        }));
        assert_eq!(
            app.host().undo_calls.lock().unwrap().as_slice(),
            &[("iced-delegated".to_string(), "iced-operator".to_string())]
        );
        assert_eq!(app.state().approval_cards[0].status, ApprovalStatus::RolledBack);
    }

    #[test]
    fn iced_cockpit_ignores_reapprove_on_executed_rolledback_and_rejected_cards() {
        let mut app = IcedCockpitApp::new(DelegatingMockIcedHost::new(), GuapShellMode::FlagshipAppliance);
        let card = app.stage_action("ads_delete", "{}").expect("staged");

        let mut executed = card.clone();
        executed.status = ApprovalStatus::Executed {
            custody_root_sha256: "fedcba9876543210".to_string(),
            can_undo: true,
        };
        *app.host().approve_result.lock().unwrap() = Some(Ok(executed.clone()));
        let _ = app.update(CockpitMessage::Action(GuapShellAction::ApproveCard {
            card_id: card.card_id.clone(),
            typed_confirmation: Some("TOKEN99".to_string()),
        }));
        assert_eq!(app.host().approve_calls.lock().unwrap().len(), 1);
        app.host().approve_calls.lock().unwrap().clear();

        // Re-approving Executed card under DryRunOnly, ReadOnlyOnly, or AllowMutating must not mutate status or call host
        for posture in [
            UiPolicyPosture::DryRunOnly,
            UiPolicyPosture::ReadOnlyOnly,
            UiPolicyPosture::AllowMutating,
        ] {
            let _ = app.update(CockpitMessage::Action(GuapShellAction::SetPolicyPosture(posture)));
            let _ = app.update(CockpitMessage::Action(GuapShellAction::ApproveCard {
                card_id: card.card_id.clone(),
                typed_confirmation: Some("TOKEN99".to_string()),
            }));
            assert!(app.host().approve_calls.lock().unwrap().is_empty());
            assert_eq!(app.state().approval_cards[0].status, executed.status);
            assert!(
                app.state()
                    .status_banner
                    .as_deref()
                    .is_some_and(|s| s.contains("is not pending approval"))
            );
        }
        let _ = app.view();

        // RolledBack and Rejected cards also refuse re-approval without calling host and render cleanly
        for terminal in [ApprovalStatus::RolledBack, ApprovalStatus::Rejected] {
            app.state.approval_cards[0].status = terminal.clone();
            for posture in [UiPolicyPosture::DryRunOnly, UiPolicyPosture::AllowMutating] {
                let _ = app.update(CockpitMessage::Action(GuapShellAction::SetPolicyPosture(posture)));
                let _ = app.update(CockpitMessage::Action(GuapShellAction::ApproveCard {
                    card_id: card.card_id.clone(),
                    typed_confirmation: Some("TOKEN99".to_string()),
                }));
                assert!(app.host().approve_calls.lock().unwrap().is_empty());
                assert_eq!(app.state().approval_cards[0].status, terminal);
                assert!(
                    app.state()
                        .status_banner
                        .as_deref()
                        .is_some_and(|s| s.contains("is not pending approval"))
                );
            }
            let _ = app.view();
        }
    }

    #[test]
    fn iced_approval_card_banner_handles_non_ascii_custody_hash_safely() {
        let mut app = IcedCockpitApp::new(DelegatingMockIcedHost::new(), GuapShellMode::FlagshipAppliance);
        let card = app.stage_action("ads_delete", "{}").expect("staged");

        for can_undo in [true, false] {
            let mut executed = card.clone();
            executed.status = ApprovalStatus::Executed {
                custody_root_sha256: "0123456789🦀abcdef".to_string(),
                can_undo,
            };
            let direct_banner = approval_card_banner(&executed);
            assert!(direct_banner.contains("0123456789🦀a"));

            app.state.approval_cards[0].status = ApprovalStatus::Pending;
            *app.host().approve_result.lock().unwrap() = Some(Ok(executed));
            let _ = app.update(CockpitMessage::Action(GuapShellAction::ApproveCard {
                card_id: card.card_id.clone(),
                typed_confirmation: Some("TOKEN99".to_string()),
            }));
            assert!(
                app.state()
                    .status_banner
                    .as_deref()
                    .is_some_and(|s| s.contains("0123456789🦀a"))
            );
        }
    }

    #[test]
    fn iced_cockpit_header_badges_follow_shell_target_state() {
        let mut app = IcedCockpitApp::new(DelegatingMockIcedHost::new(), GuapShellMode::FlagshipAppliance);
        assert_eq!(app.profile_badge_label(), "Profile: Live Host");
        assert_eq!(app.mount_badge_label(), "Mount: RW ALERT");

        app.state.host_posture.target_kind = TargetEnvironment::UsbForensics {
            evidence_root: "E:\\".to_string(),
            custody_dir: "C:\\custody".to_string(),
        };
        assert_eq!(app.profile_badge_label(), "Profile: USB Forensics");
        assert_eq!(app.mount_badge_label(), "Mount: UNVERIFIED");

        app.state.host_posture.read_only_mount_verified = true;
        assert_eq!(app.mount_badge_label(), "Mount: RO PASS");

        app.state.host_posture.target_kind = TargetEnvironment::OfflineArtifact {
            path: "evidence.E01".to_string(),
        };
        assert_eq!(app.profile_badge_label(), "Profile: Offline Target");
    }

    #[test]
    fn run_runbook_selects_runbook_tool_gates_banner_and_sanitizes_export_stem() {
        struct RunbookTestHost {
            fail_runbook: bool,
        }

        impl SuiteWorkbenchHost for RunbookTestHost {
            fn suite_id(&self) -> &'static str {
                "guap"
            }

            fn display_title(&self) -> &'static str {
                "GUAP Flagship"
            }

            fn default_posture(&self) -> UiPolicyPosture {
                UiPolicyPosture::ReadOnlyOnly
            }

            fn domain_tree(&self) -> Vec<DomainCategoryNode> {
                vec![DomainCategoryNode {
                    category_id: "tools".to_string(),
                    label: "Tools".to_string(),
                    tools: vec![DomainToolEntry {
                        tool_id: "ads_scan".to_string(),
                        label: "ADS Scan".to_string(),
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
                if tool_id.starts_with("runbook:") && self.fail_runbook {
                    return Err(format!("runbook execution failed for {tool_id}"));
                }
                let schema = TableSchema::new(
                    tool_id,
                    "Runbook Results",
                    vec![ColumnDef::new("step", "Step", ColumnType::Text)],
                );
                Ok(TableSnapshot {
                    tool_id: tool_id.to_string(),
                    data: TableData {
                        schema,
                        rows: vec![Row::new(1, vec![CellValue::Text("ok".to_string())])],
                        total_rows: 1,
                    },
                    cli_preview: format!("guap {tool_id}"),
                    custody_root_sha256: Some("abc123".to_string()),
                })
            }

            fn build_cli_preview(&self, tool_id: &str, _query: &GuapQuery, _target: &TargetEnvironment) -> String {
                format!("guap {tool_id}")
            }

            fn parse_cli_into_state(&mut self, _raw_cli: &str) -> Result<(String, GuapQuery, Vec<String>), String> {
                Err("unused".to_string())
            }

            fn stage_mutating_action(&self, _tool_id: &str, _args_json: &str) -> Result<ApprovalCardViewModel, String> {
                Err("unused".to_string())
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let mut ok_app = IcedCockpitApp::new(
            RunbookTestHost { fail_runbook: false },
            GuapShellMode::FlagshipAppliance,
        )
        .with_export_dir(tmp.path());
        assert_eq!(ok_app.state().selected_tool, "ads_scan");

        let _ = ok_app.update(CockpitMessage::RunRunbook("health_and_security_posture".to_string()));
        assert!(!ok_app.is_runbook_dashboard_open());
        assert_eq!(ok_app.state().selected_tool, "runbook:health_and_security_posture");
        assert_eq!(
            ok_app.state().current_snapshot.as_ref().map(|s| s.tool_id.as_str()),
            Some("runbook:health_and_security_posture")
        );
        assert!(
            ok_app
                .state()
                .status_banner
                .as_deref()
                .is_some_and(|s| s.contains("executed"))
        );

        // Exporting a runbook snapshot sanitizes ':' to '_'
        let _ = ok_app.update(CockpitMessage::ExportTable(ExportFormat::Csv));
        assert!(tmp.path().join("runbook_health_and_security_posture.csv").is_file());
        assert!(
            tmp.path()
                .join("runbook_health_and_security_posture.csv.custody.json")
                .is_file()
        );

        // Failure in runbook execution preserves error banner and does NOT set "executed"
        let mut err_app = IcedCockpitApp::new(RunbookTestHost { fail_runbook: true }, GuapShellMode::FlagshipAppliance);
        let _ = err_app.update(CockpitMessage::RunRunbook("broken_rb".to_string()));
        assert_eq!(err_app.state().selected_tool, "runbook:broken_rb");
        let banner = err_app.state().status_banner.as_deref().unwrap_or_default();
        assert!(
            banner.contains("runbook execution failed"),
            "unexpected banner: {banner}"
        );
        assert!(!banner.contains("executed"));
    }
}
