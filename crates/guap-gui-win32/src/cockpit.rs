//! Headless Win32 5-zone cockpit state, accelerator dispatch, and `SuiteWorkbenchHost` bridge.
//!
//! Compiled unconditionally (including `--no-default-features`) with zero `COMCTL32.dll`
//! linkage so layout invariants, keyboard shortcuts, `NM_CUSTOMDRAW` diff tinting, and
//! `-32003` safety refusals can be tested headlessly across platforms.

use guap_table::{
    ApprovalCardViewModel, ApprovalStatus, DiffKind, GuapQuery, GuapShellAction, GuapShellMode, GuapShellState,
    InspectorTab, PivotEntity, RollbackContract, SuiteWorkbenchHost,
};

/// Win32 `NM_CUSTOMDRAW` row background tint derived from `TableTextCompare`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiffTint {
    None,
    Added,
    Removed,
    Modified,
}

impl DiffTint {
    /// Converts a `guap_table::DiffKind` into a Win32 `DiffTint`.
    pub fn from_diff_kind(kind: Option<DiffKind>) -> Self {
        match kind {
            Some(DiffKind::Added) => Self::Added,
            Some(DiffKind::Removed) => Self::Removed,
            Some(DiffKind::Modified) => Self::Modified,
            Some(DiffKind::Unchanged) | None => Self::None,
        }
    }

    /// Returns a Win32 `COLORREF` (`0x00BBGGRR`) tint suitable for `NMLVCUSTOMDRAW::clrTextBk`.
    pub fn colorref(self, dark_mode: bool) -> Option<u32> {
        match (self, dark_mode) {
            (Self::None, _) => None,
            // Emerald tint (#10B981 blended onto #0F1216 / #F8FAFC)
            (Self::Added, true) => Some(0x0024_3314),
            (Self::Added, false) => Some(0x00E5_F7DF),
            // Crimson tint (#EF4444 blended)
            (Self::Removed, true) => Some(0x001E_1A3B),
            (Self::Removed, false) => Some(0x00E2_E2FE),
            // Amber tint (#F59E0B blended)
            (Self::Modified, true) => Some(0x0015_2A36),
            (Self::Modified, false) => Some(0x00C7_F3FE),
        }
    }
}

/// Entry for a Win32 `TrackPopupMenu` cross-suite entity pivot item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PivotMenuItem {
    pub label: String,
    pub target_suite: String,
    pub target_tool: String,
}

/// Headless Win32 cockpit state wrapping `GuapShellState`.
#[derive(Debug, Clone)]
pub struct Win32ShellState {
    pub shell: GuapShellState,
}

impl Win32ShellState {
    /// Creates a new Win32 shell state for the given mode and suite defaults.
    pub fn new(host: &dyn SuiteWorkbenchHost, mode: GuapShellMode) -> Self {
        let mut shell = GuapShellState::new(mode, host.suite_id(), host.default_posture());
        if let Some(first_tool) = host.domain_tree().into_iter().flat_map(|cat| cat.tools).next() {
            shell.selected_tool = first_tool.tool_id;
        }
        Self { shell }
    }

    /// Translates Win32 virtual key codes (`WM_KEYDOWN` / accelerator table) into unified shell actions.
    pub fn translate_accelerator(ctrl: bool, shift: bool, vk_code: u16) -> Option<GuapShellAction> {
        const VK_F5: u16 = 0x74;
        const VK_1: u16 = 0x31;
        const VK_2: u16 = 0x32;
        const VK_3: u16 = 0x33;
        const VK_4: u16 = 0x34;
        const VK_A: u16 = 0x41;
        const VK_B: u16 = 0x42;
        const VK_E: u16 = 0x45;
        const VK_F: u16 = 0x46;
        const VK_K: u16 = 0x4B;
        const VK_L: u16 = 0x4C;

        match (ctrl, shift, vk_code) {
            (false, false, VK_F5) => Some(GuapShellAction::RefreshActiveTool),
            (true, false, VK_K) => Some(GuapShellAction::OpenCommandPalette),
            (true, false, VK_F) => Some(GuapShellAction::FocusGuapQuery),
            (true, false, VK_L) => Some(GuapShellAction::ToggleLiveCliBar),
            (true, false, VK_B) => Some(GuapShellAction::TogglePinBaseline),
            (true, false, VK_E) => Some(GuapShellAction::OpenExportPanel),
            (true, true, VK_A) => Some(GuapShellAction::ToggleAiApprovalDrawer),
            (true, false, VK_1) => Some(GuapShellAction::SwitchInspectorTab(InspectorTab::StructuredJson)),
            (true, false, VK_2) => Some(GuapShellAction::SwitchInspectorTab(InspectorTab::HexAndStream)),
            (true, false, VK_3) => Some(GuapShellAction::SwitchInspectorTab(InspectorTab::ValidationAndDiff)),
            (true, false, VK_4) => Some(GuapShellAction::SwitchInspectorTab(InspectorTab::ExportAndCustody)),
            _ => None,
        }
    }

    /// Builds context-menu pivot items for a right-clicked semantic cell entity.
    pub fn build_pivot_menu_items(entity: &PivotEntity) -> Vec<PivotMenuItem> {
        match entity {
            PivotEntity::Pid(_) | PivotEntity::ProcessName(_) => vec![
                PivotMenuItem {
                    label: "Inspect Kernel Handles & Threads (sys2rust)".to_string(),
                    target_suite: "sys2rust".to_string(),
                    target_tool: "process_handles".to_string(),
                },
                PivotMenuItem {
                    label: "Filter Active TCP/UDP Sockets (net2rust)".to_string(),
                    target_suite: "net2rust".to_string(),
                    target_tool: "socket_table".to_string(),
                },
                PivotMenuItem {
                    label: "Correlate EVTX 4688 Process Creation (forensics2rust)".to_string(),
                    target_suite: "forensics2rust".to_string(),
                    target_tool: "evtx_process_create".to_string(),
                },
            ],
            PivotEntity::FilePath(_) => vec![
                PivotMenuItem {
                    label: "Compute 5x Cryptographic Hashes (fs2rust)".to_string(),
                    target_suite: "fs2rust".to_string(),
                    target_tool: "hash_file".to_string(),
                },
                PivotMenuItem {
                    label: "Inspect NTFS ADS & $UsnJrnl (fs2rust)".to_string(),
                    target_suite: "fs2rust".to_string(),
                    target_tool: "ntfs_ads_scan".to_string(),
                },
                PivotMenuItem {
                    label: "Inspect PE32/PE32+/.NET Headers (sys2rust)".to_string(),
                    target_suite: "sys2rust".to_string(),
                    target_tool: "pe_inspect".to_string(),
                },
            ],
            PivotEntity::IpAddr(_) | PivotEntity::DomainOrUrl(_) => vec![
                PivotMenuItem {
                    label: "Offline GeoIP / WHOIS / RDAP Lookup (net2rust)".to_string(),
                    target_suite: "net2rust".to_string(),
                    target_tool: "osint_lookup".to_string(),
                },
                PivotMenuItem {
                    label: "Search Browser Cache & History (chrome2rust)".to_string(),
                    target_suite: "chrome2rust".to_string(),
                    target_tool: "history_search".to_string(),
                },
            ],
            PivotEntity::RegistryKey(_) => vec![
                PivotMenuItem {
                    label: "Inspect regf Hive Key & LastWrite (forensics2rust)".to_string(),
                    target_suite: "forensics2rust".to_string(),
                    target_tool: "hive_key_inspect".to_string(),
                },
                PivotMenuItem {
                    label: "Audit Startup / ShellEx Registration (sys2rust)".to_string(),
                    target_suite: "sys2rust".to_string(),
                    target_tool: "startup_audit".to_string(),
                },
            ],
            PivotEntity::Sha256(_) => vec![PivotMenuItem {
                label: "Find Matching Hash Across Target Volume (fs2rust)".to_string(),
                target_suite: "fs2rust".to_string(),
                target_tool: "hash_match".to_string(),
            }],
        }
    }

    /// Returns the `NM_CUSTOMDRAW` diff tint for a visible row index.
    pub fn row_diff_tint(&self, row_idx: usize) -> DiffTint {
        DiffTint::from_diff_kind(self.shell.row_diff_kind(row_idx))
    }
}

/// Reusable 5-zone Win32 cockpit controller parameterized by any `SuiteWorkbenchHost`.
pub struct Win32CockpitWindow<H: SuiteWorkbenchHost> {
    host: H,
    state: Win32ShellState,
}

impl<H: SuiteWorkbenchHost> Win32CockpitWindow<H> {
    /// Constructs a new cockpit window controller and populates its initial tool snapshot if available.
    pub fn new(host: H, mode: GuapShellMode) -> Self {
        let state = Win32ShellState::new(&host, mode);
        let mut window = Self { host, state };
        if !window.state.shell.selected_tool.is_empty() {
            let _ = window.refresh_active_tool();
        }
        window
    }

    /// Returns an immutable reference to the underlying `Win32ShellState`.
    pub fn state(&self) -> &Win32ShellState {
        &self.state
    }

    /// Returns an immutable reference to the mounted `SuiteWorkbenchHost`.
    pub fn host(&self) -> &H {
        &self.host
    }

    /// Returns the active target profile badge text for the native cockpit header.
    pub fn profile_badge_label(&self) -> String {
        format!("Profile: {}", self.state.shell.host_posture.profile_label())
    }

    /// Returns the evidence mount badge text for the native cockpit header.
    pub fn mount_badge_label(&self) -> String {
        format!("Mount: {}", self.state.shell.host_posture.mount_status().badge_label())
    }

    /// Toggles the Zone 5 inspector between `HexAndStream` and `StructuredJson`.
    pub fn toggle_hex_inspector(&mut self) -> InspectorTab {
        let next = if self.state.shell.inspector_tab == InspectorTab::HexAndStream {
            InspectorTab::StructuredJson
        } else {
            InspectorTab::HexAndStream
        };
        self.dispatch(GuapShellAction::SwitchInspectorTab(next));
        next
    }

    /// Dispatches a `GuapShellAction`, refreshing or hydrating CLI state via `SuiteWorkbenchHost` when needed.
    pub fn dispatch(&mut self, action: GuapShellAction) {
        match action {
            GuapShellAction::RefreshActiveTool => {
                let _ = self.refresh_active_tool();
            }
            GuapShellAction::SelectTool { ref suite, ref tool_id } => {
                let next_tool = tool_id.clone();
                self.state.shell.dispatch(GuapShellAction::SelectTool {
                    suite: suite.clone(),
                    tool_id: next_tool,
                });
                let _ = self.refresh_active_tool();
            }
            GuapShellAction::ApplyCliString(raw_cli) => match self.host.parse_cli_into_state(&raw_cli) {
                Ok((tool_id, query, warnings)) => {
                    self.state.shell.selected_tool = tool_id.clone();
                    self.state.shell.query_text = query.filter_expr.clone().unwrap_or_default();
                    self.state.shell.cli_preview = raw_cli;
                    if !warnings.is_empty() {
                        self.state.shell.status_banner = Some(warnings.join(" | "));
                    }
                    let _ = self.execute_tool_with_query(&tool_id, &query);
                }
                Err(err) => {
                    self.state.shell.status_banner = Some(format!("CLI parse error: {err}"));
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
            other => self.state.shell.dispatch(other),
        }
    }

    fn handle_approve_card_action(&mut self, card_id: String, typed_confirmation: Option<String>) {
        let Some(idx) = self
            .state
            .shell
            .approval_cards
            .iter()
            .position(|c| c.card_id == card_id)
        else {
            self.state.shell.dispatch(GuapShellAction::ApproveCard {
                card_id,
                typed_confirmation,
            });
            return;
        };

        if !matches!(
            self.state.shell.approval_cards[idx].status,
            ApprovalStatus::Pending | ApprovalStatus::RefusedReadOnlyLock
        ) {
            self.state.shell.dispatch(GuapShellAction::ApproveCard {
                card_id,
                typed_confirmation,
            });
            return;
        }

        if !self.state.shell.effective_policy().is_mutating_allowed() {
            self.state.shell.dispatch(GuapShellAction::ApproveCard {
                card_id,
                typed_confirmation,
            });
            return;
        }

        if let RollbackContract::IrreversibleConfirmToken { required_token } =
            &self.state.shell.approval_cards[idx].rollback
        {
            let provided = typed_confirmation.as_deref().unwrap_or_default().trim();
            if provided != required_token {
                self.state.shell.dispatch(GuapShellAction::ApproveCard {
                    card_id,
                    typed_confirmation,
                });
                return;
            }
        }

        match self.host.approve_mutating_card(&card_id, "win32-operator") {
            Some(Ok(updated)) => {
                self.state.shell.status_banner = Some(approval_card_banner(&updated));
                self.state.shell.approval_cards[idx] = updated;
            }
            Some(Err(err)) => {
                self.state.shell.status_banner = Some(format!("Approval execution failed for {card_id}: {err}"));
            }
            None => {
                self.state.shell.dispatch(GuapShellAction::ApproveCard {
                    card_id,
                    typed_confirmation,
                });
            }
        }
    }

    fn handle_undo_card_action(&mut self, card_id: String) {
        if !self.state.shell.effective_policy().is_mutating_allowed() {
            self.state.shell.dispatch(GuapShellAction::UndoExecutedCard { card_id });
            return;
        }
        let Some(idx) = self
            .state
            .shell
            .approval_cards
            .iter()
            .position(|c| c.card_id == card_id)
        else {
            self.state.shell.dispatch(GuapShellAction::UndoExecutedCard { card_id });
            return;
        };
        if !matches!(
            self.state.shell.approval_cards[idx].status,
            ApprovalStatus::Executed { can_undo: true, .. }
        ) {
            self.state.shell.dispatch(GuapShellAction::UndoExecutedCard { card_id });
            return;
        }

        match self.host.undo_executed_card(&card_id, "win32-operator") {
            Some(Ok(updated)) => {
                self.state.shell.status_banner = Some(undo_card_banner(&updated));
                self.state.shell.approval_cards[idx] = updated;
            }
            Some(Err(err)) => {
                self.state.shell.status_banner = Some(format!("Rollback failed for {card_id}: {err}"));
            }
            None => {
                self.state.shell.dispatch(GuapShellAction::UndoExecutedCard { card_id });
            }
        }
    }

    /// Executes the active read-only tool using the current `GuapQuery` text and target environment.
    pub fn refresh_active_tool(&mut self) -> Result<(), String> {
        let tool_id = self.state.shell.selected_tool.clone();
        if tool_id.is_empty() {
            return Err("No active tool selected".to_string());
        }
        let mut query = GuapQuery::new();
        if !self.state.shell.query_text.trim().is_empty() {
            query.filter_expr = Some(self.state.shell.query_text.clone());
        }
        self.execute_tool_with_query(&tool_id, &query)
    }

    /// Stages a mutating action into the shell's SQLite Approval Card list.
    pub fn stage_action(&mut self, tool_id: &str, args_json: &str) -> Result<ApprovalCardViewModel, String> {
        let card = self.host.stage_mutating_action(tool_id, args_json)?;
        self.state.shell.approval_cards.push(card.clone());
        Ok(card)
    }

    fn execute_tool_with_query(&mut self, tool_id: &str, query: &GuapQuery) -> Result<(), String> {
        let target = self.state.shell.host_posture.target_kind.clone();
        match self.host.execute_readonly_table(tool_id, query, &target) {
            Ok(mut snapshot) => {
                if snapshot.cli_preview.is_empty() {
                    snapshot.cli_preview = self.host.build_cli_preview(tool_id, query, &target);
                }
                self.state.shell.set_snapshot(snapshot);
                Ok(())
            }
            Err(err) => {
                self.state.shell.status_banner = Some(err.clone());
                Err(err)
            }
        }
    }

    /// Returns an immutable reference to the active `TableSnapshot`, if loaded.
    pub fn current_snapshot(&self) -> Option<&guap_table::TableSnapshot> {
        self.state.shell.current_snapshot.as_ref()
    }

    /// Exports the active snapshot to `path` in `fmt`, enforcing the `UsbForensics`
    /// `evidence_root` write boundary before creating any artifact or sidecar.
    pub fn export_snapshot_to_path(
        &mut self,
        path: &std::path::Path,
        fmt: guap_export::ExportFormat,
    ) -> Result<guap_export::CustodyManifest, String> {
        let Some(snap) = self.state.shell.current_snapshot.as_ref() else {
            let msg = "No active snapshot to export".to_string();
            self.state.shell.status_banner = Some(msg.clone());
            return Err(msg);
        };
        if let Err(refusal) = crate::state::validate_export_target(&self.state.shell.host_posture.target_kind, path) {
            self.state.shell.status_banner = Some(refusal.clone());
            return Err(refusal);
        }
        match guap_export::write_table_export(&snap.data, path, fmt, &guap_export::ExportOptions::default()) {
            Ok(manifest) => {
                let msg = format!(
                    "Exported {} -> {} (SHA-256: {}...)",
                    fmt,
                    path.display(),
                    &manifest.merkle_root_sha256[..12.min(manifest.merkle_root_sha256.len())]
                );
                if let Some(active) = self.state.shell.current_snapshot.as_mut() {
                    active.custody_root_sha256 = Some(manifest.merkle_root_sha256.clone());
                }
                self.state.shell.status_banner = Some(msg);
                Ok(manifest)
            }
            Err(err) => {
                let msg = format!("Export failed: {err}");
                self.state.shell.status_banner = Some(msg.clone());
                Err(msg)
            }
        }
    }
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

/// Launches the native Win32 5-zone cockpit window for any [`SuiteWorkbenchHost`].
///
/// Under `--no-default-features`, non-Windows targets, or test builds without a Common-Controls v6
/// manifest, this safely returns an error stub instead of linking `COMCTL32.dll`.
#[cfg(all(windows, feature = "native-host", not(test)))]
pub fn run_win32_cockpit<H: SuiteWorkbenchHost + 'static>(
    host: H,
    mode: GuapShellMode,
    title: impl Into<String>,
) -> anyhow::Result<()> {
    crate::host::run_win32_cockpit_native(host, mode, title.into())
}

/// Launches the native Win32 5-zone cockpit window for any [`SuiteWorkbenchHost`].
///
/// Under `--no-default-features`, non-Windows targets, or test builds without a Common-Controls v6
/// manifest, this safely returns an error stub instead of linking `COMCTL32.dll`.
#[cfg(not(all(windows, feature = "native-host", not(test))))]
pub fn run_win32_cockpit<H: SuiteWorkbenchHost + 'static>(
    _host: H,
    _mode: GuapShellMode,
    _title: impl Into<String>,
) -> anyhow::Result<()> {
    anyhow::bail!("guap-gui-win32 native cockpit host requires Windows, feature \"native-host\", and non-test build")
}

#[cfg(test)]
mod tests {
    use super::*;
    use guap_table::{
        CellValue, ColumnDef, ColumnType, DomainCategoryNode, DomainToolEntry, ForensicCaseLock, Row, TableData,
        TableSchema, TableSnapshot, TargetEnvironment, UiPolicyPosture,
    };

    struct MockSuiteHost {
        version: u64,
    }

    impl SuiteWorkbenchHost for MockSuiteHost {
        fn suite_id(&self) -> &'static str {
            "sys2rust"
        }

        fn display_title(&self) -> &'static str {
            "sys2rust Process & Firmware"
        }

        fn default_posture(&self) -> UiPolicyPosture {
            UiPolicyPosture::DryRunOnly
        }

        fn domain_tree(&self) -> Vec<DomainCategoryNode> {
            vec![DomainCategoryNode {
                category_id: "proc".to_string(),
                label: "Processes".to_string(),
                tools: vec![DomainToolEntry {
                    tool_id: "proc_list".to_string(),
                    label: "Process List".to_string(),
                    is_mutating: false,
                    target_mode_label: "Dual".to_string(),
                }],
            }]
        }

        fn execute_readonly_table(
            &self,
            tool_id: &str,
            query: &GuapQuery,
            target: &TargetEnvironment,
        ) -> Result<TableSnapshot, String> {
            let schema = TableSchema::new(
                tool_id,
                "Processes",
                vec![
                    ColumnDef::new("pid", "PID", ColumnType::Uint),
                    ColumnDef::new("name", "Name", ColumnType::Text),
                ],
            );
            let rows = if self.version == 0 {
                vec![
                    Row::new(
                        1,
                        vec![CellValue::Uint(1044), CellValue::Text("svchost.exe".to_string())],
                    ),
                    Row::new(2, vec![CellValue::Uint(4812), CellValue::Text("agent.exe".to_string())]),
                ]
            } else {
                vec![
                    Row::new(
                        1,
                        vec![CellValue::Uint(1044), CellValue::Text("svchost.exe".to_string())],
                    ),
                    Row::new(
                        2,
                        vec![CellValue::Uint(4812), CellValue::Text("agent_v2.exe".to_string())],
                    ),
                    Row::new(3, vec![CellValue::Uint(9001), CellValue::Text("new.exe".to_string())]),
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
                cli_preview: self.build_cli_preview(tool_id, query, target),
                custody_root_sha256: Some("abc123".to_string()),
            })
        }

        fn build_cli_preview(&self, tool_id: &str, query: &GuapQuery, _target: &TargetEnvironment) -> String {
            match &query.filter_expr {
                Some(expr) => format!("sys2rust {tool_id} --filter \"{expr}\""),
                None => format!("sys2rust {tool_id}"),
            }
        }

        fn parse_cli_into_state(&mut self, raw_cli: &str) -> Result<(String, GuapQuery, Vec<String>), String> {
            if raw_cli.contains("--bad") {
                return Err("unknown flag --bad".to_string());
            }
            let mut query = GuapQuery::new();
            query.filter_expr = Some("pid > 1000".to_string());
            Ok(("proc_list".to_string(), query, Vec::new()))
        }

        fn stage_mutating_action(&self, tool_id: &str, args_json: &str) -> Result<ApprovalCardViewModel, String> {
            Ok(ApprovalCardViewModel {
                card_id: "win32-card-1".to_string(),
                suite: "sys2rust".to_string(),
                tool_name: tool_id.to_string(),
                cli_preview: format!("sys2rust {tool_id}"),
                json_rpc_args: args_json.to_string(),
                dry_run_diff_summary: vec!["Terminate PID 4812".to_string()],
                validation_warnings: Vec::new(),
                rollback: RollbackContract::IrreversibleConfirmToken {
                    required_token: "PID4812".to_string(),
                },
                status: ApprovalStatus::Pending,
            })
        }
    }

    #[test]
    fn accelerators_map_all_unified_cockpit_shortcuts() {
        assert_eq!(
            Win32ShellState::translate_accelerator(true, false, 0x4B),
            Some(GuapShellAction::OpenCommandPalette)
        );
        assert_eq!(
            Win32ShellState::translate_accelerator(true, false, 0x46),
            Some(GuapShellAction::FocusGuapQuery)
        );
        assert_eq!(
            Win32ShellState::translate_accelerator(true, false, 0x4C),
            Some(GuapShellAction::ToggleLiveCliBar)
        );
        assert_eq!(
            Win32ShellState::translate_accelerator(true, false, 0x42),
            Some(GuapShellAction::TogglePinBaseline)
        );
        assert_eq!(
            Win32ShellState::translate_accelerator(false, false, 0x74),
            Some(GuapShellAction::RefreshActiveTool)
        );
        assert_eq!(
            Win32ShellState::translate_accelerator(true, false, 0x45),
            Some(GuapShellAction::OpenExportPanel)
        );
        assert_eq!(
            Win32ShellState::translate_accelerator(true, true, 0x41),
            Some(GuapShellAction::ToggleAiApprovalDrawer)
        );
        assert_eq!(
            Win32ShellState::translate_accelerator(true, false, 0x33),
            Some(GuapShellAction::SwitchInspectorTab(InspectorTab::ValidationAndDiff))
        );
    }

    #[test]
    fn win32_cockpit_enforces_forensic_lock_token_gate_and_diff_tints() {
        let mut cockpit = Win32CockpitWindow::new(MockSuiteHost { version: 0 }, GuapShellMode::FlagshipAppliance);
        assert_eq!(cockpit.state().shell.selected_tool, "proc_list");
        assert!(cockpit.state().shell.current_snapshot.is_some());

        // Pin baseline and simulate updated host snapshot
        cockpit.dispatch(GuapShellAction::TogglePinBaseline);
        cockpit.host.version = 1;
        cockpit.dispatch(GuapShellAction::RefreshActiveTool);

        assert_eq!(cockpit.state().row_diff_tint(0), DiffTint::None);
        assert_eq!(cockpit.state().row_diff_tint(1), DiffTint::Modified);
        assert_eq!(cockpit.state().row_diff_tint(2), DiffTint::Added);
        assert!(DiffTint::Added.colorref(true).is_some());

        // Stage and test ForensicCaseLock -32003 refusal
        let card = cockpit.stage_action("proc_kill", "{\"pid\":4812}").expect("staged");
        cockpit.dispatch(GuapShellAction::ToggleForensicCaseLock(Some(ForensicCaseLock {
            enabled: true,
            case_id: "INC-204".to_string(),
            evidence_id: "EV-01".to_string(),
            examiner: "analyst".to_string(),
            bates_prefix: None,
        })));
        cockpit.dispatch(GuapShellAction::ApproveCard {
            card_id: card.card_id.clone(),
            typed_confirmation: Some("PID4812".to_string()),
        });
        assert_eq!(
            cockpit.state().shell.approval_cards[0].status,
            ApprovalStatus::RefusedReadOnlyLock
        );

        // Release lock, arm mutating, require exact token
        cockpit.dispatch(GuapShellAction::ToggleForensicCaseLock(None));
        cockpit.dispatch(GuapShellAction::SetPolicyPosture(UiPolicyPosture::AllowMutating));
        cockpit.dispatch(GuapShellAction::ApproveCard {
            card_id: card.card_id.clone(),
            typed_confirmation: Some("WRONG".to_string()),
        });
        assert_eq!(
            cockpit.state().shell.approval_cards[0].status,
            ApprovalStatus::RefusedReadOnlyLock
        );
        cockpit.dispatch(GuapShellAction::ApproveCard {
            card_id: card.card_id,
            typed_confirmation: Some("PID4812".to_string()),
        });
        assert!(matches!(
            cockpit.state().shell.approval_cards[0].status,
            ApprovalStatus::Executed { can_undo: false, .. }
        ));
    }

    #[test]
    fn run_win32_cockpit_stub_and_cli_pivot_menu_work_headlessly() {
        let err = run_win32_cockpit(
            MockSuiteHost { version: 0 },
            GuapShellMode::StandaloneSuite,
            "sys2rust Cockpit",
        )
        .unwrap_err();
        assert!(err.to_string().contains("native cockpit host"));

        let mut cockpit = Win32CockpitWindow::new(MockSuiteHost { version: 0 }, GuapShellMode::StandaloneSuite);
        assert!(!cockpit.state().shell.ai_drawer_open);

        // Bidirectional CLI -> GUI hydration
        cockpit.dispatch(GuapShellAction::ApplyCliString(
            "sys2rust proc_list --filter \"pid > 1000\"".to_string(),
        ));
        assert_eq!(cockpit.state().shell.query_text, "pid > 1000");

        // Invalid CLI surfaces banner without panicking
        cockpit.dispatch(GuapShellAction::ApplyCliString("sys2rust --bad".to_string()));
        assert!(
            cockpit
                .state()
                .shell
                .status_banner
                .as_deref()
                .is_some_and(|s| s.contains("CLI parse error"))
        );

        // TrackPopupMenu pivot items populated for typed entities
        let pid_pivots = Win32ShellState::build_pivot_menu_items(&PivotEntity::Pid(4812));
        assert_eq!(pid_pivots.len(), 3);
        assert_eq!(pid_pivots[0].target_suite, "sys2rust");
        let sha_pivots = Win32ShellState::build_pivot_menu_items(&PivotEntity::Sha256("abcd".to_string()));
        assert_eq!(sha_pivots.len(), 1);
        assert_eq!(sha_pivots[0].target_suite, "fs2rust");
    }

    struct DelegatingMockWin32Host {
        approve_calls: std::sync::Mutex<Vec<(String, String)>>,
        undo_calls: std::sync::Mutex<Vec<(String, String)>>,
        approve_result: std::sync::Mutex<Option<Result<ApprovalCardViewModel, String>>>,
        undo_result: std::sync::Mutex<Option<Result<ApprovalCardViewModel, String>>>,
        irreversible: bool,
    }

    impl DelegatingMockWin32Host {
        fn new(irreversible: bool) -> Self {
            Self {
                approve_calls: std::sync::Mutex::new(Vec::new()),
                undo_calls: std::sync::Mutex::new(Vec::new()),
                approve_result: std::sync::Mutex::new(None),
                undo_result: std::sync::Mutex::new(None),
                irreversible,
            }
        }
    }

    impl SuiteWorkbenchHost for DelegatingMockWin32Host {
        fn suite_id(&self) -> &'static str {
            "sys2rust"
        }

        fn display_title(&self) -> &'static str {
            "sys2rust"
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
            format!("sys2rust {tool_id}")
        }

        fn parse_cli_into_state(&mut self, _raw_cli: &str) -> Result<(String, GuapQuery, Vec<String>), String> {
            Err("unused".to_string())
        }

        fn stage_mutating_action(&self, tool_id: &str, args_json: &str) -> Result<ApprovalCardViewModel, String> {
            Ok(ApprovalCardViewModel {
                card_id: "card-delegated".to_string(),
                suite: "sys2rust".to_string(),
                tool_name: tool_id.to_string(),
                cli_preview: format!("sys2rust {tool_id}"),
                json_rpc_args: args_json.to_string(),
                dry_run_diff_summary: vec!["preview".to_string()],
                validation_warnings: Vec::new(),
                rollback: if self.irreversible {
                    RollbackContract::IrreversibleConfirmToken {
                        required_token: "CONFIRM42".to_string(),
                    }
                } else {
                    RollbackContract::ReversibleSnapshot {
                        snapshot_manifest_path: "custody/snap.json".to_string(),
                    }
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
    fn win32_cockpit_enforces_preconditions_before_host_delegation() {
        let mut cockpit = Win32CockpitWindow::new(DelegatingMockWin32Host::new(true), GuapShellMode::FlagshipAppliance);
        let card = cockpit.stage_action("svc_restart", "{}").expect("staged");

        // 1. DryRunOnly blocks approval without calling host
        cockpit.dispatch(GuapShellAction::SetPolicyPosture(UiPolicyPosture::DryRunOnly));
        cockpit.dispatch(GuapShellAction::ApproveCard {
            card_id: card.card_id.clone(),
            typed_confirmation: Some("CONFIRM42".to_string()),
        });
        assert!(cockpit.host().approve_calls.lock().unwrap().is_empty());
        assert_eq!(
            cockpit.state().shell.approval_cards[0].status,
            ApprovalStatus::RefusedReadOnlyLock
        );

        // 2. UsbForensics blocks approval without calling host
        cockpit.dispatch(GuapShellAction::SetPolicyPosture(UiPolicyPosture::AllowMutating));
        cockpit.state.shell.host_posture.target_kind = TargetEnvironment::UsbForensics {
            evidence_root: "E:\\ev".to_string(),
            custody_dir: "C:\\custody".to_string(),
        };
        cockpit.dispatch(GuapShellAction::ApproveCard {
            card_id: card.card_id.clone(),
            typed_confirmation: Some("CONFIRM42".to_string()),
        });
        assert!(cockpit.host().approve_calls.lock().unwrap().is_empty());
        cockpit.state.shell.host_posture.target_kind = TargetEnvironment::LiveHost;

        // 3. Token mismatch does not call host and preserves prior RefusedReadOnlyLock status
        cockpit.dispatch(GuapShellAction::ApproveCard {
            card_id: card.card_id.clone(),
            typed_confirmation: Some("WRONG".to_string()),
        });
        assert!(cockpit.host().approve_calls.lock().unwrap().is_empty());
        assert_eq!(
            cockpit.state().shell.approval_cards[0].status,
            ApprovalStatus::RefusedReadOnlyLock
        );

        // 4. Undo on non-undoable card never calls host
        cockpit.dispatch(GuapShellAction::UndoExecutedCard {
            card_id: card.card_id.clone(),
        });
        assert!(cockpit.host().undo_calls.lock().unwrap().is_empty());

        // 5. Host error keeps prior status intact and surfaces banner
        *cockpit.host().approve_result.lock().unwrap() = Some(Err("bridge offline".to_string()));
        cockpit.dispatch(GuapShellAction::ApproveCard {
            card_id: card.card_id.clone(),
            typed_confirmation: Some("CONFIRM42".to_string()),
        });
        assert_eq!(
            cockpit.host().approve_calls.lock().unwrap().as_slice(),
            &[("card-delegated".to_string(), "win32-operator".to_string())]
        );
        assert_eq!(
            cockpit.state().shell.approval_cards[0].status,
            ApprovalStatus::RefusedReadOnlyLock
        );
        assert!(
            cockpit
                .state()
                .shell
                .status_banner
                .as_deref()
                .is_some_and(|s| s.contains("bridge offline"))
        );

        // 6. Host success updates status + custody hash + banner, then reversible undo delegation works
        let mut executed = card.clone();
        executed.status = ApprovalStatus::Executed {
            custody_root_sha256: "abcdef1234567890".to_string(),
            can_undo: true,
        };
        *cockpit.host().approve_result.lock().unwrap() = Some(Ok(executed.clone()));
        cockpit.dispatch(GuapShellAction::ApproveCard {
            card_id: card.card_id.clone(),
            typed_confirmation: Some("CONFIRM42".to_string()),
        });
        assert_eq!(cockpit.state().shell.approval_cards[0].status, executed.status);
        assert!(
            cockpit
                .state()
                .shell
                .status_banner
                .as_deref()
                .is_some_and(|s| s.contains("abcdef123456"))
        );

        // 7. Undo blocked under ForensicCaseLock without calling host
        cockpit.dispatch(GuapShellAction::ToggleForensicCaseLock(Some(ForensicCaseLock {
            enabled: true,
            case_id: "CASE-9".to_string(),
            evidence_id: "EV-9".to_string(),
            examiner: "analyst".to_string(),
            bates_prefix: None,
        })));
        cockpit.dispatch(GuapShellAction::UndoExecutedCard {
            card_id: card.card_id.clone(),
        });
        assert!(cockpit.host().undo_calls.lock().unwrap().is_empty());
        assert_eq!(cockpit.state().shell.approval_cards[0].status, executed.status);

        // 8. Undo error keeps Executed status, then Ok transitions to RolledBack
        cockpit.dispatch(GuapShellAction::ToggleForensicCaseLock(None));
        cockpit.dispatch(GuapShellAction::SetPolicyPosture(UiPolicyPosture::AllowMutating));
        *cockpit.host().undo_result.lock().unwrap() = Some(Err("snapshot missing".to_string()));
        cockpit.dispatch(GuapShellAction::UndoExecutedCard {
            card_id: card.card_id.clone(),
        });
        assert_eq!(
            cockpit.host().undo_calls.lock().unwrap().as_slice(),
            &[("card-delegated".to_string(), "win32-operator".to_string())]
        );
        assert_eq!(cockpit.state().shell.approval_cards[0].status, executed.status);
        assert!(
            cockpit
                .state()
                .shell
                .status_banner
                .as_deref()
                .is_some_and(|s| s.contains("snapshot missing"))
        );

        let mut rolled = executed;
        rolled.status = ApprovalStatus::RolledBack;
        *cockpit.host().undo_result.lock().unwrap() = Some(Ok(rolled));
        cockpit.dispatch(GuapShellAction::UndoExecutedCard { card_id: card.card_id });
        assert_eq!(
            cockpit.state().shell.approval_cards[0].status,
            ApprovalStatus::RolledBack
        );
    }

    #[test]
    fn win32_cockpit_ignores_reapprove_on_executed_rolledback_and_rejected_cards() {
        let mut cockpit = Win32CockpitWindow::new(DelegatingMockWin32Host::new(true), GuapShellMode::FlagshipAppliance);
        let card = cockpit.stage_action("svc_restart", "{}").expect("staged");

        let mut executed = card.clone();
        executed.status = ApprovalStatus::Executed {
            custody_root_sha256: "abcdef1234567890".to_string(),
            can_undo: true,
        };
        *cockpit.host().approve_result.lock().unwrap() = Some(Ok(executed.clone()));
        cockpit.dispatch(GuapShellAction::ApproveCard {
            card_id: card.card_id.clone(),
            typed_confirmation: Some("CONFIRM42".to_string()),
        });
        assert_eq!(cockpit.host().approve_calls.lock().unwrap().len(), 1);
        cockpit.host().approve_calls.lock().unwrap().clear();

        // Re-approving Executed card under DryRunOnly, ReadOnlyOnly, or AllowMutating must not mutate status or call host
        for posture in [
            UiPolicyPosture::DryRunOnly,
            UiPolicyPosture::ReadOnlyOnly,
            UiPolicyPosture::AllowMutating,
        ] {
            cockpit.dispatch(GuapShellAction::SetPolicyPosture(posture));
            cockpit.dispatch(GuapShellAction::ApproveCard {
                card_id: card.card_id.clone(),
                typed_confirmation: Some("CONFIRM42".to_string()),
            });
            assert!(cockpit.host().approve_calls.lock().unwrap().is_empty());
            assert_eq!(cockpit.state().shell.approval_cards[0].status, executed.status);
            assert!(
                cockpit
                    .state()
                    .shell
                    .status_banner
                    .as_deref()
                    .is_some_and(|s| s.contains("is not pending approval"))
            );
        }

        // RolledBack and Rejected cards also refuse re-approval without calling host
        for terminal in [ApprovalStatus::RolledBack, ApprovalStatus::Rejected] {
            cockpit.state.shell.approval_cards[0].status = terminal.clone();
            for posture in [UiPolicyPosture::DryRunOnly, UiPolicyPosture::AllowMutating] {
                cockpit.dispatch(GuapShellAction::SetPolicyPosture(posture));
                cockpit.dispatch(GuapShellAction::ApproveCard {
                    card_id: card.card_id.clone(),
                    typed_confirmation: Some("CONFIRM42".to_string()),
                });
                assert!(cockpit.host().approve_calls.lock().unwrap().is_empty());
                assert_eq!(cockpit.state().shell.approval_cards[0].status, terminal);
                assert!(
                    cockpit
                        .state()
                        .shell
                        .status_banner
                        .as_deref()
                        .is_some_and(|s| s.contains("is not pending approval"))
                );
            }
        }
    }

    #[test]
    fn win32_approval_card_banner_handles_non_ascii_custody_hash_safely() {
        let mut cockpit =
            Win32CockpitWindow::new(DelegatingMockWin32Host::new(false), GuapShellMode::FlagshipAppliance);
        let card = cockpit.stage_action("svc_restart", "{}").expect("staged");

        for can_undo in [true, false] {
            let mut executed = card.clone();
            executed.status = ApprovalStatus::Executed {
                custody_root_sha256: "0123456789🦀abcdef".to_string(),
                can_undo,
            };
            let direct_banner = approval_card_banner(&executed);
            assert!(direct_banner.contains("0123456789🦀a"));

            cockpit.state.shell.approval_cards[0].status = ApprovalStatus::Pending;
            *cockpit.host().approve_result.lock().unwrap() = Some(Ok(executed));
            cockpit.dispatch(GuapShellAction::ApproveCard {
                card_id: card.card_id.clone(),
                typed_confirmation: None,
            });
            assert!(
                cockpit
                    .state()
                    .shell
                    .status_banner
                    .as_deref()
                    .is_some_and(|s| s.contains("0123456789🦀a"))
            );
        }
    }

    #[test]
    fn win32_cockpit_usb_forensics_refuses_export_inside_evidence_root() {
        let tmp = tempfile::tempdir().unwrap();
        let evidence_root = tmp.path().join("usb_evidence");
        let custody_dir = tmp.path().join("custody_out");
        std::fs::create_dir_all(&evidence_root).unwrap();
        std::fs::create_dir_all(&custody_dir).unwrap();

        let mut cockpit = Win32CockpitWindow::new(MockSuiteHost { version: 0 }, GuapShellMode::FlagshipAppliance);
        cockpit.state.shell.host_posture.target_kind = TargetEnvironment::UsbForensics {
            evidence_root: evidence_root.to_string_lossy().into_owned(),
            custody_dir: custody_dir.to_string_lossy().into_owned(),
        };

        let nested_in_evidence = evidence_root.join("nested").join("deep").join("leak.csv");
        let err = cockpit
            .export_snapshot_to_path(&nested_in_evidence, guap_export::ExportFormat::Csv)
            .unwrap_err();
        assert_eq!(err, crate::state::USB_FORENSICS_EXPORT_REFUSAL);
        assert_eq!(
            cockpit.state().shell.status_banner.as_deref(),
            Some(crate::state::USB_FORENSICS_EXPORT_REFUSAL)
        );
        assert!(!nested_in_evidence.exists());

        let traversal_in_evidence = custody_dir
            .join("nonexistent")
            .join("..")
            .join("..")
            .join("usb_evidence")
            .join("leak.md");
        let traversal_err = cockpit
            .export_snapshot_to_path(&traversal_in_evidence, guap_export::ExportFormat::Markdown)
            .unwrap_err();
        assert_eq!(traversal_err, crate::state::USB_FORENSICS_EXPORT_REFUSAL);
        assert!(!traversal_in_evidence.exists());

        let safe_out = custody_dir.join("cockpit_export.csv");
        let manifest = cockpit
            .export_snapshot_to_path(&safe_out, guap_export::ExportFormat::Csv)
            .unwrap();
        assert_eq!(
            cockpit
                .current_snapshot()
                .and_then(|s| s.custody_root_sha256.as_deref()),
            Some(manifest.merkle_root_sha256.as_str())
        );
        assert!(safe_out.is_file());
    }

    #[test]
    fn win32_cockpit_header_badges_follow_shell_target_state() {
        let mut cockpit = Win32CockpitWindow::new(MockSuiteHost { version: 0 }, GuapShellMode::FlagshipAppliance);
        assert_eq!(cockpit.profile_badge_label(), "Profile: Live Host");
        assert_eq!(cockpit.mount_badge_label(), "Mount: RW ALERT");

        cockpit.state.shell.host_posture.target_kind = TargetEnvironment::UsbForensics {
            evidence_root: "E:\\".to_string(),
            custody_dir: "C:\\custody".to_string(),
        };
        assert_eq!(cockpit.profile_badge_label(), "Profile: USB Forensics");
        assert_eq!(cockpit.mount_badge_label(), "Mount: UNVERIFIED");

        cockpit.state.shell.host_posture.read_only_mount_verified = true;
        assert_eq!(cockpit.mount_badge_label(), "Mount: RO PASS");

        cockpit.state.shell.host_posture.target_kind = TargetEnvironment::OfflineArtifact {
            path: "evidence.E01".to_string(),
        };
        assert_eq!(cockpit.profile_badge_label(), "Profile: Offline Target");
    }

    #[test]
    fn win32_cockpit_toggle_hex_inspector_switches_tabs_deterministically() {
        let mut cockpit = Win32CockpitWindow::new(MockSuiteHost { version: 0 }, GuapShellMode::StandaloneSuite);
        assert_eq!(cockpit.state().shell.inspector_tab, InspectorTab::StructuredJson);
        assert_eq!(cockpit.toggle_hex_inspector(), InspectorTab::HexAndStream);
        assert_eq!(cockpit.state().shell.inspector_tab, InspectorTab::HexAndStream);
        assert_eq!(cockpit.toggle_hex_inspector(), InspectorTab::StructuredJson);
        assert_eq!(cockpit.state().shell.inspector_tab, InspectorTab::StructuredJson);
    }
}
