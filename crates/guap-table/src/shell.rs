use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::compare::{DiffKind, TableDiff, TableTextCompare};
use crate::model::{CellValue, TableData};
use crate::provider::TableProvider;
use crate::query::GuapQuery;

/// Distinguishes flagship appliance mode (with 48px Rail + AI/Approval Drawer)
/// from standalone suite mode while keeping Zones 1-5 identical.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum GuapShellMode {
    FlagshipAppliance,
    #[default]
    StandaloneSuite,
}

/// Active execution and MCP safety gate displayed in the Zone 1 Posture Pill.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum UiPolicyPosture {
    /// Emerald (`#10B981`) — JSON-RPC `-32003` refusal on mutations.
    #[default]
    ReadOnlyOnly,
    /// Amber (`#F59E0B`) — Permits `dry_run: true` previews only.
    DryRunOnly,
    /// Crimson (`#EF4444`) — Requires `confirm_destructive` / Approval Card.
    AllowMutating,
}

impl UiPolicyPosture {
    /// Returns true only when mutating execution is armed.
    pub fn is_mutating_allowed(self) -> bool {
        matches!(self, Self::AllowMutating)
    }

    /// Returns the Zone 1 badge label for this policy posture.
    pub fn badge_label(self) -> &'static str {
        match self {
            Self::ReadOnlyOnly => "READ-ONLY (-32003 Gate)",
            Self::DryRunOnly => "DRY-RUN ONLY",
            Self::AllowMutating => "MUTATING ARMED",
        }
    }

    /// Returns the semantic hex color token for this policy posture.
    pub fn semantic_hex(self) -> &'static str {
        match self {
            Self::ReadOnlyOnly => "#10B981",
            Self::DryRunOnly => "#F59E0B",
            Self::AllowMutating => "#EF4444",
        }
    }
}

/// Host privilege and target environment state surfaced before running tools.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostTargetPosture {
    pub is_elevated_admin: bool,
    pub target_kind: TargetEnvironment,
    pub read_only_mount_verified: bool,
}

impl HostTargetPosture {
    /// Returns the active target profile shown in the cockpit.
    pub fn profile_label(&self) -> &'static str {
        self.target_kind.profile_label()
    }

    /// Returns the evidence-mount status without inferring verification from the selected target.
    pub fn mount_status(&self) -> EvidenceMountStatus {
        match &self.target_kind {
            TargetEnvironment::LiveHost => EvidenceMountStatus::Writable,
            TargetEnvironment::OfflineArtifact { .. } | TargetEnvironment::UsbForensics { .. } => {
                if self.read_only_mount_verified {
                    EvidenceMountStatus::ReadOnlyVerified
                } else {
                    EvidenceMountStatus::Unverified
                }
            }
            TargetEnvironment::ConnectedDevice { .. } => EvidenceMountStatus::Unverified,
        }
    }
}

/// Evidence mount state displayed in the cockpit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvidenceMountStatus {
    ReadOnlyVerified,
    Writable,
    Unverified,
}

impl EvidenceMountStatus {
    /// Returns the concise cockpit badge label for this mount state.
    pub const fn badge_label(self) -> &'static str {
        match self {
            Self::ReadOnlyVerified => "RO PASS",
            Self::Writable => "RW ALERT",
            Self::Unverified => "UNVERIFIED",
        }
    }
}

impl Default for HostTargetPosture {
    fn default() -> Self {
        Self {
            is_elevated_admin: false,
            target_kind: TargetEnvironment::LiveHost,
            read_only_mount_verified: false,
        }
    }
}

/// Target source environment displayed in the Zone 1 Target Source Selector.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum TargetEnvironment {
    #[default]
    LiveHost,
    OfflineArtifact {
        path: String,
    },
    UsbForensics {
        evidence_root: String,
        custody_dir: String,
    },
    ConnectedDevice {
        transport: String,
        serial: String,
    },
}

impl TargetEnvironment {
    /// Returns the concise active-profile badge label for the cockpit.
    pub fn profile_label(&self) -> &'static str {
        match self {
            Self::LiveHost => "Live Host",
            Self::OfflineArtifact { .. } => "Offline Target",
            Self::UsbForensics { .. } => "USB Forensics",
            Self::ConnectedDevice { .. } => "Connected Device",
        }
    }

    /// Returns a concise display label for the Zone 1 target selector.
    pub fn display_label(&self) -> String {
        match self {
            Self::LiveHost => "Live Host".to_string(),
            Self::OfflineArtifact { path } => format!("Offline: {path}"),
            Self::UsbForensics { evidence_root, .. } => format!("USB Forensics: {evidence_root}"),
            Self::ConnectedDevice { transport, serial } => format!("{transport}: {serial}"),
        }
    }
}

/// Persistent DFIR Evidence Locker lock (forces `UiPolicyPosture::ReadOnlyOnly`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ForensicCaseLock {
    pub enabled: bool,
    pub case_id: String,
    pub evidence_id: String,
    pub examiner: String,
    pub bates_prefix: Option<String>,
}

/// Active tab in the Zone 5 Synchronized 4-Lens Inspector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum InspectorTab {
    #[default]
    StructuredJson,
    HexAndStream,
    ValidationAndDiff,
    ExportAndCustody,
}

/// Semantic cell entity tags enabling cross-suite right-click pivots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PivotEntity {
    Pid(u32),
    ProcessName(String),
    FilePath(String),
    IpAddr(String),
    DomainOrUrl(String),
    RegistryKey(String),
    Sha256(String),
}

/// Three-part human-in-the-loop Approval Card view model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalCardViewModel {
    pub card_id: String,
    pub suite: String,
    pub tool_name: String,
    pub cli_preview: String,
    pub json_rpc_args: String,
    pub dry_run_diff_summary: Vec<String>,
    pub validation_warnings: Vec<String>,
    pub rollback: RollbackContract,
    pub status: ApprovalStatus,
}

/// Rollback contract and confirmation gate for a staged Approval Card.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RollbackContract {
    ReversibleSnapshot { snapshot_manifest_path: String },
    IrreversibleConfirmToken { required_token: String },
}

/// Lifecycle state of a staged Approval Card.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ApprovalStatus {
    Pending,
    /// `-32003 SAFETY REFUSAL` feedback state when Read-Only lock is active.
    RefusedReadOnlyLock,
    Executed {
        custody_root_sha256: String,
        can_undo: bool,
    },
    RolledBack,
    Rejected,
    /// Preview diverged on revalidation before execution; card cannot be approved.
    Stale,
}

/// Metadata entry for a single tool in the Zone 2 Domain Tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainToolEntry {
    pub tool_id: String,
    pub label: String,
    pub is_mutating: bool,
    pub target_mode_label: String,
}

/// Category node in the Zone 2 Domain Tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainCategoryNode {
    pub category_id: String,
    pub label: String,
    pub tools: Vec<DomainToolEntry>,
}

/// Output snapshot returned by `SuiteWorkbenchHost::execute_readonly_table`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TableSnapshot {
    pub tool_id: String,
    pub data: TableData,
    pub cli_preview: String,
    pub custody_root_sha256: Option<String>,
}

/// Unified keyboard and toolbar command enum shared by WinSafe and Iced 0.14.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuapShellAction {
    /// `Ctrl+K`
    OpenCommandPalette,
    /// `Ctrl+F`
    FocusGuapQuery,
    /// `Ctrl+L`
    ToggleLiveCliBar,
    /// `Ctrl+B`
    TogglePinBaseline,
    /// `F5`
    RefreshActiveTool,
    /// `Ctrl+E`
    OpenExportPanel,
    /// `Ctrl+Shift+A` (`FlagshipAppliance`)
    ToggleAiApprovalDrawer,
    /// `Ctrl+1..4`
    SwitchInspectorTab(InspectorTab),
    SetPolicyPosture(UiPolicyPosture),
    ToggleForensicCaseLock(Option<ForensicCaseLock>),
    SelectTool {
        suite: String,
        tool_id: String,
    },
    SelectRow(usize),
    /// Bidirectional CLI -> GUI hydration.
    ApplyCliString(String),
    TriggerCrossSuitePivot {
        target_suite: String,
        target_tool: String,
        entity: PivotEntity,
    },
    ApproveCard {
        card_id: String,
        typed_confirmation: Option<String>,
    },
    UndoExecutedCard {
        card_id: String,
    },
    ToggleThemeDarkLight,
}

/// Suite plug-in trait implemented by `*2rust` suites and `guap` to drive Win32 and Iced hosts.
pub trait SuiteWorkbenchHost: Send + Sync {
    fn suite_id(&self) -> &'static str;
    fn display_title(&self) -> &'static str;
    fn default_posture(&self) -> UiPolicyPosture;
    fn domain_tree(&self) -> Vec<DomainCategoryNode>;
    fn execute_readonly_table(
        &self,
        tool_id: &str,
        query: &GuapQuery,
        target: &TargetEnvironment,
    ) -> Result<TableSnapshot, String>;
    fn build_cli_preview(&self, tool_id: &str, query: &GuapQuery, target: &TargetEnvironment) -> String;
    fn parse_cli_into_state(&mut self, raw_cli: &str) -> Result<(String, GuapQuery, Vec<String>), String>;
    fn stage_mutating_action(&self, tool_id: &str, args_json: &str) -> Result<ApprovalCardViewModel, String>;

    fn approve_mutating_card(&self, _card_id: &str, _actor: &str) -> Option<Result<ApprovalCardViewModel, String>> {
        None
    }

    fn undo_executed_card(&self, _card_id: &str, _actor: &str) -> Option<Result<ApprovalCardViewModel, String>> {
        None
    }
}

/// Headless 5-zone shell state machine shared by `guap-gui-win32` and `guap-gui-iced`.
#[derive(Debug, Clone)]
pub struct GuapShellState {
    pub mode: GuapShellMode,
    pub policy_posture: UiPolicyPosture,
    pub locked_readonly: bool,
    pub host_posture: HostTargetPosture,
    pub forensic_lock: Option<ForensicCaseLock>,
    pub dark_mode: bool,
    pub command_palette_open: bool,
    pub live_cli_bar_open: bool,
    pub ai_drawer_open: bool,
    pub inspector_tab: InspectorTab,
    pub selected_suite: String,
    pub selected_tool: String,
    pub query_text: String,
    pub cli_preview: String,
    pub selected_row: Option<usize>,
    pub current_snapshot: Option<TableSnapshot>,
    pub pinned_baseline: Option<TableSnapshot>,
    pub latest_diff: Option<TableDiff>,
    pub approval_cards: Vec<ApprovalCardViewModel>,
    pub status_banner: Option<String>,
}

impl GuapShellState {
    /// Initializes a shell state for the given mode and suite default posture.
    pub fn new(mode: GuapShellMode, suite_id: impl Into<String>, default_posture: UiPolicyPosture) -> Self {
        let locked_readonly = matches!(default_posture, UiPolicyPosture::ReadOnlyOnly);
        Self {
            mode,
            policy_posture: default_posture,
            locked_readonly,
            host_posture: HostTargetPosture::default(),
            forensic_lock: None,
            dark_mode: true,
            command_palette_open: false,
            live_cli_bar_open: true,
            ai_drawer_open: matches!(mode, GuapShellMode::FlagshipAppliance),
            inspector_tab: InspectorTab::StructuredJson,
            selected_suite: suite_id.into(),
            selected_tool: String::new(),
            query_text: String::new(),
            cli_preview: String::new(),
            selected_row: None,
            current_snapshot: None,
            pinned_baseline: None,
            latest_diff: None,
            approval_cards: Vec::new(),
            status_banner: None,
        }
    }

    /// Returns the effective safety posture after accounting for Forensic Case Lock and USB mode.
    pub fn effective_policy(&self) -> UiPolicyPosture {
        if self.forensic_lock.as_ref().is_some_and(|lock| lock.enabled)
            || matches!(self.host_posture.target_kind, TargetEnvironment::UsbForensics { .. })
        {
            UiPolicyPosture::ReadOnlyOnly
        } else {
            self.policy_posture
        }
    }

    /// Updates the active table snapshot and recomputes `TableTextCompare` if a baseline is pinned.
    pub fn set_snapshot(&mut self, snapshot: TableSnapshot) {
        self.cli_preview = snapshot.cli_preview.clone();
        self.selected_tool = snapshot.tool_id.clone();
        self.selected_row = (!snapshot.data.rows.is_empty()).then_some(0);
        self.latest_diff = self
            .pinned_baseline
            .as_ref()
            .and_then(|baseline| compute_snapshot_diff(&baseline.data, &snapshot.data).ok());
        self.current_snapshot = Some(snapshot);
    }

    /// Returns the diff classification for a visible row index when a baseline is pinned.
    pub fn row_diff_kind(&self, row_idx: usize) -> Option<DiffKind> {
        let diff = self.latest_diff.as_ref()?;
        let row = self.current_snapshot.as_ref()?.data.rows.get(row_idx)?;
        diff.rows
            .iter()
            .find(|d| d.right_row.as_ref().is_some_and(|r| r.id == row.id))
            .map(|d| d.kind)
    }

    /// Dispatches a pure state transition for a `GuapShellAction`.
    pub fn dispatch(&mut self, action: GuapShellAction) {
        match action {
            GuapShellAction::OpenCommandPalette => {
                self.command_palette_open = !self.command_palette_open;
            }
            GuapShellAction::FocusGuapQuery => {
                self.status_banner = Some("Focused GuapQuery bar (Ctrl+F)".to_string());
            }
            GuapShellAction::ToggleLiveCliBar => {
                self.live_cli_bar_open = !self.live_cli_bar_open;
            }
            GuapShellAction::TogglePinBaseline => {
                if self.pinned_baseline.is_some() {
                    self.pinned_baseline = None;
                    self.latest_diff = None;
                    self.status_banner = Some("Cleared pinned diff baseline".to_string());
                } else if let Some(curr) = self.current_snapshot.clone() {
                    self.latest_diff = compute_snapshot_diff(&curr.data, &curr.data).ok();
                    self.pinned_baseline = Some(curr);
                    self.status_banner = Some("Pinned current snapshot as diff baseline".to_string());
                }
            }
            GuapShellAction::RefreshActiveTool => {
                self.status_banner = Some("Refresh requested".to_string());
            }
            GuapShellAction::OpenExportPanel => {
                self.inspector_tab = InspectorTab::ExportAndCustody;
            }
            GuapShellAction::ToggleAiApprovalDrawer => {
                if matches!(self.mode, GuapShellMode::FlagshipAppliance) {
                    self.ai_drawer_open = !self.ai_drawer_open;
                }
            }
            GuapShellAction::SwitchInspectorTab(tab) => {
                self.inspector_tab = tab;
            }
            GuapShellAction::SetPolicyPosture(next) => {
                if self.locked_readonly || self.forensic_lock.as_ref().is_some_and(|l| l.enabled) {
                    self.policy_posture = UiPolicyPosture::ReadOnlyOnly;
                    self.status_banner = Some("-32003 SAFETY REFUSAL: Policy is locked to ReadOnlyOnly".to_string());
                } else if matches!(self.host_posture.target_kind, TargetEnvironment::UsbForensics { .. })
                    && next != UiPolicyPosture::ReadOnlyOnly
                {
                    self.policy_posture = UiPolicyPosture::ReadOnlyOnly;
                    self.status_banner =
                        Some("-32003 SAFETY REFUSAL: USB Forensics mode enforces ReadOnlyOnly".to_string());
                } else {
                    self.policy_posture = next;
                    self.status_banner = Some(format!("Policy set to {}", next.badge_label()));
                }
            }
            GuapShellAction::ToggleForensicCaseLock(lock) => match lock {
                Some(case_lock) if case_lock.enabled => {
                    self.policy_posture = UiPolicyPosture::ReadOnlyOnly;
                    self.status_banner = Some(format!(
                        "Forensic Case Locker active ({}) — ReadOnlyOnly locked",
                        case_lock.case_id
                    ));
                    self.forensic_lock = Some(case_lock);
                }
                _ => {
                    self.forensic_lock = None;
                    self.status_banner = Some("Forensic Case Locker released".to_string());
                }
            },
            GuapShellAction::SelectTool { suite, tool_id } => {
                self.selected_suite = suite;
                self.selected_tool = tool_id;
                self.command_palette_open = false;
            }
            GuapShellAction::SelectRow(idx) => {
                if let Some(snap) = &self.current_snapshot
                    && idx < snap.data.rows.len()
                {
                    self.selected_row = Some(idx);
                }
            }
            GuapShellAction::ApplyCliString(cli) => {
                self.cli_preview = cli;
            }
            GuapShellAction::TriggerCrossSuitePivot {
                target_suite,
                target_tool,
                entity,
            } => {
                self.selected_suite = target_suite;
                self.selected_tool = target_tool;
                self.query_text = pivot_entity_filter(&entity);
            }
            GuapShellAction::ApproveCard {
                card_id,
                typed_confirmation,
            } => {
                self.handle_approve_card(&card_id, typed_confirmation.as_deref());
            }
            GuapShellAction::UndoExecutedCard { card_id } => {
                self.handle_undo_card(&card_id);
            }
            GuapShellAction::ToggleThemeDarkLight => {
                self.dark_mode = !self.dark_mode;
            }
        }
    }

    fn handle_approve_card(&mut self, card_id: &str, typed_confirmation: Option<&str>) {
        let effective = self.effective_policy();
        let Some(card) = self.approval_cards.iter_mut().find(|c| c.card_id == card_id) else {
            self.status_banner = Some(format!("Approval Card '{card_id}' not found"));
            return;
        };

        if !matches!(
            card.status,
            ApprovalStatus::Pending | ApprovalStatus::RefusedReadOnlyLock
        ) {
            self.status_banner = Some(format!("Approval Card '{card_id}' is not pending approval"));
            return;
        }

        if !effective.is_mutating_allowed() {
            card.status = ApprovalStatus::RefusedReadOnlyLock;
            self.status_banner = Some(
                "-32003 SAFETY REFUSAL: Approval blocked while ReadOnlyOnly or DryRunOnly posture is active"
                    .to_string(),
            );
            return;
        }

        match &card.rollback {
            RollbackContract::IrreversibleConfirmToken { required_token } => {
                let provided = typed_confirmation.unwrap_or_default().trim();
                if provided != required_token {
                    self.status_banner = Some(format!(
                        "Confirmation mismatch: type '{required_token}' exactly to authorize irreversible action"
                    ));
                    return;
                }
                card.status = ApprovalStatus::Executed {
                    custody_root_sha256: format!("executed:{}", card.card_id),
                    can_undo: false,
                };
                self.status_banner = Some(format!("Executed irreversible card {}", card.card_id));
            }
            RollbackContract::ReversibleSnapshot { .. } => {
                card.status = ApprovalStatus::Executed {
                    custody_root_sha256: format!("custody:{}", card.card_id),
                    can_undo: true,
                };
                self.status_banner = Some(format!(
                    "Executed reversible card {} (1-Click Undo ready)",
                    card.card_id
                ));
            }
        }
    }

    fn handle_undo_card(&mut self, card_id: &str) {
        if !self.effective_policy().is_mutating_allowed() {
            self.status_banner = Some(
                "-32003 SAFETY REFUSAL: Rollback blocked while ReadOnlyOnly or DryRunOnly posture is active"
                    .to_string(),
            );
            return;
        }
        let Some(card) = self.approval_cards.iter_mut().find(|c| c.card_id == card_id) else {
            return;
        };
        if matches!(card.status, ApprovalStatus::Executed { can_undo: true, .. }) {
            card.status = ApprovalStatus::RolledBack;
            self.status_banner = Some(format!("Rolled back card {} via CustodyManifest", card.card_id));
        }
    }
}

/// Converts a `PivotEntity` into a default `GuapQuery` filter expression.
pub fn pivot_entity_filter(entity: &PivotEntity) -> String {
    match entity {
        PivotEntity::Pid(pid) => format!("pid == {pid}"),
        PivotEntity::ProcessName(name) => format!("process contains \"{}\"", escape_filter_str(name)),
        PivotEntity::FilePath(path) => format!("path contains \"{}\"", escape_filter_str(path)),
        PivotEntity::IpAddr(ip) => format!("remote_addr contains \"{}\"", escape_filter_str(ip)),
        PivotEntity::DomainOrUrl(host) => format!("url contains \"{}\"", escape_filter_str(host)),
        PivotEntity::RegistryKey(key) => format!("key contains \"{}\"", escape_filter_str(key)),
        PivotEntity::Sha256(hash) => format!("sha256 == \"{}\"", escape_filter_str(hash)),
    }
}

fn escape_filter_str(input: &str) -> String {
    input.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Splits a CLI command string into tokens, preserving whitespace inside single- or double-quoted
/// arguments and unescaping `\"` and `\\` within double quotes.
fn split_cli_tokens(raw: &str) -> Result<Vec<String>, String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    let mut chars = raw.chars().peekable();

    while let Some(ch) = chars.next() {
        match quote {
            Some('"') => match ch {
                '"' => quote = None,
                '\\' => match chars.peek().copied() {
                    Some('"') => {
                        chars.next();
                        current.push('"');
                    }
                    Some('\\') => {
                        chars.next();
                        current.push('\\');
                    }
                    _ => current.push('\\'),
                },
                other => current.push(other),
            },
            Some('\'') => {
                if ch == '\'' {
                    quote = None;
                } else {
                    current.push(ch);
                }
            }
            Some(_) => unreachable!(),
            None => match ch {
                '"' | '\'' => {
                    quote = Some(ch);
                    in_token = true;
                }
                c if c.is_whitespace() => {
                    if in_token {
                        tokens.push(std::mem::take(&mut current));
                        in_token = false;
                    }
                }
                other => {
                    current.push(other);
                    in_token = true;
                }
            },
        }
    }

    if quote.is_some() {
        return Err("unterminated quote in CLI command".to_string());
    }
    if in_token {
        tokens.push(current);
    }
    Ok(tokens)
}

/// Generic `SuiteWorkbenchHost` adapter wrapping any suite's `Vec<Arc<dyn TableProvider>>`.
pub struct TableProvidersWorkbenchHost {
    suite_id: &'static str,
    display_title: &'static str,
    default_posture: UiPolicyPosture,
    providers: Vec<Arc<dyn TableProvider>>,
    irreversible_tokens: Vec<&'static str>,
}

impl TableProvidersWorkbenchHost {
    /// Creates a new `TableProvidersWorkbenchHost` from a suite ID, static title, posture, and providers.
    pub fn new(
        suite_id: &'static str,
        display_title: &'static str,
        default_posture: UiPolicyPosture,
        providers: Vec<Arc<dyn TableProvider>>,
    ) -> Self {
        Self {
            suite_id,
            display_title,
            default_posture,
            providers,
            irreversible_tokens: Vec::new(),
        }
    }

    /// Configures tool/argument substrings that require typed token confirmation on staged Approval Cards.
    pub fn with_irreversible_tokens(mut self, tokens: Vec<&'static str>) -> Self {
        self.irreversible_tokens = tokens;
        self
    }

    /// Returns the wrapped `TableProvider` slice.
    pub fn providers(&self) -> &[Arc<dyn TableProvider>] {
        &self.providers
    }
}

impl SuiteWorkbenchHost for TableProvidersWorkbenchHost {
    fn suite_id(&self) -> &'static str {
        self.suite_id
    }

    fn display_title(&self) -> &'static str {
        self.display_title
    }

    fn default_posture(&self) -> UiPolicyPosture {
        self.default_posture
    }

    fn domain_tree(&self) -> Vec<DomainCategoryNode> {
        let mut grouped: BTreeMap<String, Vec<DomainToolEntry>> = BTreeMap::new();
        for provider in &self.providers {
            let tool_id = provider.tool_id();
            let category = tool_id
                .split_once('.')
                .map(|(prefix, _)| prefix.to_string())
                .unwrap_or_else(|| "tools".to_string());
            grouped.entry(category).or_default().push(DomainToolEntry {
                tool_id: tool_id.to_string(),
                label: provider.schema().title,
                is_mutating: !provider.is_read_only(),
                target_mode_label: "Dual".to_string(),
            });
        }
        grouped
            .into_iter()
            .map(|(cat, tools)| DomainCategoryNode {
                category_id: cat.clone(),
                label: cat,
                tools,
            })
            .collect()
    }

    fn execute_readonly_table(
        &self,
        tool_id: &str,
        query: &GuapQuery,
        target: &TargetEnvironment,
    ) -> Result<TableSnapshot, String> {
        let provider = self
            .providers
            .iter()
            .find(|p| p.tool_id() == tool_id)
            .ok_or_else(|| format!("unknown tool_id '{tool_id}' in {}", self.suite_id))?;
        let data = query.execute_provider(provider.as_ref()).map_err(|e| e.to_string())?;
        Ok(TableSnapshot {
            tool_id: tool_id.to_string(),
            data,
            cli_preview: self.build_cli_preview(tool_id, query, target),
            custody_root_sha256: None,
        })
    }

    fn build_cli_preview(&self, tool_id: &str, query: &GuapQuery, _target: &TargetEnvironment) -> String {
        match &query.filter_expr {
            Some(expr) if !expr.trim().is_empty() => {
                format!("{} {tool_id} --filter \"{}\"", self.suite_id, escape_filter_str(expr))
            }
            _ => format!("{} {tool_id}", self.suite_id),
        }
    }

    fn parse_cli_into_state(&mut self, raw_cli: &str) -> Result<(String, GuapQuery, Vec<String>), String> {
        let tokens = split_cli_tokens(raw_cli)?;
        if tokens.is_empty() {
            return Err("empty CLI command".to_string());
        }
        let mut query = GuapQuery::new();
        let mut filter_value_idx = None;
        for (idx, tok) in tokens.iter().enumerate() {
            if tok == "--filter" {
                let expr = tokens
                    .get(idx + 1)
                    .ok_or_else(|| "missing filter expression after '--filter'".to_string())?;
                query.filter_expr = Some(expr.clone());
                filter_value_idx = Some(idx + 1);
                break;
            }
            if let Some(expr) = tok.strip_prefix("--filter=") {
                query.filter_expr = Some(expr.to_string());
                break;
            }
        }
        let tool_id = tokens
            .iter()
            .enumerate()
            .filter(|(idx, _)| Some(*idx) != filter_value_idx)
            .find(|(_, t)| self.providers.iter().any(|p| p.tool_id() == t.as_str()))
            .map(|(_, s)| s.clone())
            .or_else(|| self.providers.first().map(|p| p.tool_id().to_string()))
            .ok_or_else(|| "no providers registered".to_string())?;
        Ok((tool_id, query, Vec::new()))
    }

    fn stage_mutating_action(&self, tool_id: &str, args_json: &str) -> Result<ApprovalCardViewModel, String> {
        let lower_tool = tool_id.to_ascii_lowercase();
        let lower_args = args_json.to_ascii_lowercase();
        let matched_token = self
            .irreversible_tokens
            .iter()
            .find(|tok| {
                lower_tool.contains(&tok.to_ascii_lowercase()) || lower_args.contains(&tok.to_ascii_lowercase())
            })
            .copied();

        let rollback = match matched_token {
            Some(token) => RollbackContract::IrreversibleConfirmToken {
                required_token: token.to_string(),
            },
            None => RollbackContract::ReversibleSnapshot {
                snapshot_manifest_path: format!("custody/{}_{}.json", self.suite_id, tool_id),
            },
        };

        Ok(ApprovalCardViewModel {
            card_id: format!("{}-card-1", self.suite_id),
            suite: self.suite_id.to_string(),
            tool_name: tool_id.to_string(),
            cli_preview: format!("{} {tool_id} --args '{args_json}'", self.suite_id),
            json_rpc_args: args_json.to_string(),
            dry_run_diff_summary: vec![format!("Preview staged for {}::{}", self.suite_id, tool_id)],
            validation_warnings: Vec::new(),
            rollback,
            status: ApprovalStatus::Pending,
        })
    }
}

/// Computes a `TableTextCompare` diff using the first unique key column found or a synthetic row ID key.
fn compute_snapshot_diff(left: &TableData, right: &TableData) -> Result<TableDiff, String> {
    if let Some(first_col) = left.schema.columns.first() {
        let key_cols = vec![first_col.id.clone()];
        if has_unique_column_values(left, 0) && has_unique_column_values(right, 0) {
            return TableTextCompare::diff(left, right, &key_cols).map_err(|e| e.to_string());
        }
    }

    // Fallback when the primary column contains duplicate values: key by row ID.
    let left_keyed = with_row_id_column(left);
    let right_keyed = with_row_id_column(right);
    TableTextCompare::diff(&left_keyed, &right_keyed, &["__row_id".to_string()]).map_err(|e| e.to_string())
}

fn has_unique_column_values(data: &TableData, col_idx: usize) -> bool {
    let mut seen = BTreeSet::new();
    for row in &data.rows {
        let key = row.cells.get(col_idx).map(ToString::to_string).unwrap_or_default();
        if !seen.insert(key) {
            return false;
        }
    }
    true
}

fn with_row_id_column(data: &TableData) -> TableData {
    let mut schema = data.schema.clone();
    schema.columns.insert(
        0,
        crate::model::ColumnDef::new("__row_id", "Row ID", crate::model::ColumnType::Uint),
    );
    let rows = data
        .rows
        .iter()
        .map(|row| {
            let mut next = row.clone();
            next.cells.insert(0, CellValue::Uint(row.id));
            next
        })
        .collect();
    TableData {
        schema,
        rows,
        total_rows: data.total_rows,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ColumnDef, ColumnType, Row, TableSchema};

    #[test]
    fn host_target_posture_indicators_fail_closed() {
        let live = HostTargetPosture::default();
        assert_eq!(live.profile_label(), "Live Host");
        assert_eq!(live.target_kind.display_label(), "Live Host");
        assert_eq!(live.mount_status().badge_label(), "RW ALERT");

        let mut usb = HostTargetPosture {
            target_kind: TargetEnvironment::UsbForensics {
                evidence_root: "E:\\".to_string(),
                custody_dir: "C:\\custody".to_string(),
            },
            ..HostTargetPosture::default()
        };
        assert_eq!(usb.profile_label(), "USB Forensics");
        assert_eq!(usb.target_kind.display_label(), "USB Forensics: E:\\");
        assert_eq!(usb.mount_status().badge_label(), "UNVERIFIED");
        usb.read_only_mount_verified = true;
        assert_eq!(usb.mount_status().badge_label(), "RO PASS");

        let offline = TargetEnvironment::OfflineArtifact {
            path: "evidence.E01".to_string(),
        };
        assert_eq!(offline.profile_label(), "Offline Target");
        assert_eq!(offline.display_label(), "Offline: evidence.E01");
        assert_eq!(
            TargetEnvironment::ConnectedDevice {
                transport: "ADB".to_string(),
                serial: "device-01".to_string()
            }
            .profile_label(),
            "Connected Device"
        );
    }

    fn sample_snapshot(rows: Vec<(u64, u64, &str)>) -> TableSnapshot {
        let schema = TableSchema::new(
            "proc_list",
            "Processes",
            vec![
                ColumnDef::new("pid", "PID", ColumnType::Uint),
                ColumnDef::new("name", "Name", ColumnType::Text),
            ],
        );
        let row_vec: Vec<Row> = rows
            .into_iter()
            .map(|(id, pid, name)| Row::new(id, vec![CellValue::Uint(pid), CellValue::Text(name.to_string())]))
            .collect();
        let total = row_vec.len();
        TableSnapshot {
            tool_id: "proc_list".to_string(),
            data: TableData {
                schema,
                rows: row_vec,
                total_rows: total,
            },
            cli_preview: "sys2rust proc list".to_string(),
            custody_root_sha256: None,
        }
    }

    fn sample_cards() -> Vec<ApprovalCardViewModel> {
        vec![
            ApprovalCardViewModel {
                card_id: "card-rev".to_string(),
                suite: "fs2rust".to_string(),
                tool_name: "ads_delete".to_string(),
                cli_preview: "fs2rust ads delete C:\\tmp\\f.txt:payload".to_string(),
                json_rpc_args: "{}".to_string(),
                dry_run_diff_summary: vec!["Remove :payload stream".to_string()],
                validation_warnings: Vec::new(),
                rollback: RollbackContract::ReversibleSnapshot {
                    snapshot_manifest_path: "custody/snap.json".to_string(),
                },
                status: ApprovalStatus::Pending,
            },
            ApprovalCardViewModel {
                card_id: "card-irrev".to_string(),
                suite: "android2rust".to_string(),
                tool_name: "fastboot_flash".to_string(),
                cli_preview: "android2rust fastboot flash bootloader img".to_string(),
                json_rpc_args: "{}".to_string(),
                dry_run_diff_summary: vec!["Flash bootloader partition".to_string()],
                validation_warnings: vec!["CRITICAL_PARTITION_FLASH".to_string()],
                rollback: RollbackContract::IrreversibleConfirmToken {
                    required_token: "bootloader".to_string(),
                },
                status: ApprovalStatus::Pending,
            },
        ]
    }

    #[test]
    fn forensic_case_lock_forces_readonly_and_refuses_mutations() {
        let mut state = GuapShellState::new(GuapShellMode::FlagshipAppliance, "guap", UiPolicyPosture::AllowMutating);
        state.approval_cards = sample_cards();

        state.dispatch(GuapShellAction::ToggleForensicCaseLock(Some(ForensicCaseLock {
            enabled: true,
            case_id: "INC-204".to_string(),
            evidence_id: "EV-01".to_string(),
            examiner: "analyst".to_string(),
            bates_prefix: Some("GUAP-".to_string()),
        })));

        assert_eq!(state.effective_policy(), UiPolicyPosture::ReadOnlyOnly);

        state.dispatch(GuapShellAction::SetPolicyPosture(UiPolicyPosture::AllowMutating));
        assert_eq!(state.effective_policy(), UiPolicyPosture::ReadOnlyOnly);

        state.dispatch(GuapShellAction::ApproveCard {
            card_id: "card-rev".to_string(),
            typed_confirmation: None,
        });
        assert_eq!(state.approval_cards[0].status, ApprovalStatus::RefusedReadOnlyLock);
        assert!(
            state
                .status_banner
                .as_deref()
                .is_some_and(|s| s.contains("-32003 SAFETY REFUSAL"))
        );
    }

    #[test]
    fn irreversible_token_and_reversible_undo_behave_deterministically() {
        let mut state = GuapShellState::new(GuapShellMode::FlagshipAppliance, "guap", UiPolicyPosture::AllowMutating);
        state.approval_cards = sample_cards();

        // Wrong confirmation token must not execute
        state.dispatch(GuapShellAction::ApproveCard {
            card_id: "card-irrev".to_string(),
            typed_confirmation: Some("system".to_string()),
        });
        assert_eq!(state.approval_cards[1].status, ApprovalStatus::Pending);

        // Exact token executes without undo capability
        state.dispatch(GuapShellAction::ApproveCard {
            card_id: "card-irrev".to_string(),
            typed_confirmation: Some("bootloader".to_string()),
        });
        assert!(matches!(
            state.approval_cards[1].status,
            ApprovalStatus::Executed { can_undo: false, .. }
        ));

        // Reversible card executes and supports 1-click undo
        state.dispatch(GuapShellAction::ApproveCard {
            card_id: "card-rev".to_string(),
            typed_confirmation: None,
        });
        assert!(matches!(
            state.approval_cards[0].status,
            ApprovalStatus::Executed { can_undo: true, .. }
        ));
        state.dispatch(GuapShellAction::UndoExecutedCard {
            card_id: "card-rev".to_string(),
        });
        assert_eq!(state.approval_cards[0].status, ApprovalStatus::RolledBack);
    }

    #[test]
    fn pin_baseline_computes_added_removed_modified_diffs() {
        let mut state = GuapShellState::new(
            GuapShellMode::StandaloneSuite,
            "sys2rust",
            UiPolicyPosture::ReadOnlyOnly,
        );
        state.set_snapshot(sample_snapshot(vec![(1, 100, "init"), (2, 200, "svchost.exe")]));
        state.dispatch(GuapShellAction::TogglePinBaseline);
        assert!(state.pinned_baseline.is_some());

        state.set_snapshot(sample_snapshot(vec![(1, 100, "init-updated"), (3, 300, "agent.exe")]));

        let diff = state.latest_diff.as_ref().expect("diff computed");
        assert_eq!(diff.summary.modified, 1);
        assert_eq!(diff.summary.added, 1);
        assert_eq!(diff.summary.removed, 1);
        assert_eq!(state.row_diff_kind(0), Some(DiffKind::Modified));
        assert_eq!(state.row_diff_kind(1), Some(DiffKind::Added));
    }

    #[test]
    fn table_providers_workbench_host_groups_and_stages_irreversible_tokens() {
        let schema = TableSchema::new(
            "adb.devices",
            "Connected ADB Devices",
            vec![ColumnDef::new("serial", "Serial", ColumnType::Text)],
        );
        let provider: Arc<dyn TableProvider> = Arc::new(crate::provider::InMemoryTableProvider::new(
            "adb.devices",
            "Connected ADB Devices",
            schema,
            vec![Row::new(1, vec![CellValue::Text("emulator-5554".to_string())])],
        ));
        let host = TableProvidersWorkbenchHost::new(
            "android2rust",
            "android2rust ADB/Fastboot",
            UiPolicyPosture::DryRunOnly,
            vec![provider],
        )
        .with_irreversible_tokens(vec!["bootloader"]);

        assert_eq!(host.suite_id(), "android2rust");
        let tree = host.domain_tree();
        assert_eq!(tree.len(), 1);
        assert_eq!(tree[0].category_id, "adb");

        let snap = host
            .execute_readonly_table("adb.devices", &GuapQuery::new(), &TargetEnvironment::LiveHost)
            .expect("snapshot");
        assert_eq!(snap.data.rows.len(), 1);

        let card = host
            .stage_mutating_action("fastboot_flash", "{\"partition\":\"bootloader\"}")
            .expect("staged");
        assert!(matches!(
            card.rollback,
            RollbackContract::IrreversibleConfirmToken { ref required_token } if required_token == "bootloader"
        ));
        assert!(host.approve_mutating_card(&card.card_id, "test").is_none());
        assert!(host.undo_executed_card(&card.card_id, "test").is_none());
    }

    #[test]
    fn undo_executed_card_refuses_under_readonly_and_dry_run_without_clobbering_status() {
        let mut state = GuapShellState::new(GuapShellMode::FlagshipAppliance, "guap", UiPolicyPosture::AllowMutating);
        state.approval_cards = sample_cards();
        state.dispatch(GuapShellAction::ApproveCard {
            card_id: "card-rev".to_string(),
            typed_confirmation: None,
        });
        assert!(matches!(
            state.approval_cards[0].status,
            ApprovalStatus::Executed { can_undo: true, .. }
        ));

        // DryRunOnly blocks undo and preserves Executed { can_undo: true }
        state.dispatch(GuapShellAction::SetPolicyPosture(UiPolicyPosture::DryRunOnly));
        state.dispatch(GuapShellAction::UndoExecutedCard {
            card_id: "card-rev".to_string(),
        });
        assert!(matches!(
            state.approval_cards[0].status,
            ApprovalStatus::Executed { can_undo: true, .. }
        ));
        assert!(
            state
                .status_banner
                .as_deref()
                .is_some_and(|s| s.contains("-32003 SAFETY REFUSAL"))
        );

        // ForensicCaseLock blocks undo and preserves Executed { can_undo: true }
        state.dispatch(GuapShellAction::SetPolicyPosture(UiPolicyPosture::AllowMutating));
        state.dispatch(GuapShellAction::ToggleForensicCaseLock(Some(ForensicCaseLock {
            enabled: true,
            case_id: "CASE-1".to_string(),
            evidence_id: "EV-1".to_string(),
            examiner: "analyst".to_string(),
            bates_prefix: None,
        })));
        state.dispatch(GuapShellAction::UndoExecutedCard {
            card_id: "card-rev".to_string(),
        });
        assert!(matches!(
            state.approval_cards[0].status,
            ApprovalStatus::Executed { can_undo: true, .. }
        ));
        assert!(
            state
                .status_banner
                .as_deref()
                .is_some_and(|s| s.contains("-32003 SAFETY REFUSAL"))
        );
    }

    #[test]
    fn reapproving_executed_rolledback_or_rejected_card_preserves_status() {
        let mut state = GuapShellState::new(GuapShellMode::FlagshipAppliance, "guap", UiPolicyPosture::AllowMutating);
        state.approval_cards = sample_cards();

        // Execute reversible card
        state.dispatch(GuapShellAction::ApproveCard {
            card_id: "card-rev".to_string(),
            typed_confirmation: None,
        });
        let executed_status = state.approval_cards[0].status.clone();
        assert!(matches!(
            executed_status,
            ApprovalStatus::Executed { can_undo: true, .. }
        ));

        // Re-approving Executed card under DryRunOnly, ReadOnlyOnly, and AllowMutating must not clobber status
        for posture in [
            UiPolicyPosture::DryRunOnly,
            UiPolicyPosture::ReadOnlyOnly,
            UiPolicyPosture::AllowMutating,
        ] {
            state.dispatch(GuapShellAction::SetPolicyPosture(posture));
            state.dispatch(GuapShellAction::ApproveCard {
                card_id: "card-rev".to_string(),
                typed_confirmation: None,
            });
            assert_eq!(state.approval_cards[0].status, executed_status);
            assert!(
                state
                    .status_banner
                    .as_deref()
                    .is_some_and(|s| s.contains("is not pending approval"))
            );
        }

        // RolledBack and Rejected cards must also reject re-approval without mutating status
        state.dispatch(GuapShellAction::UndoExecutedCard {
            card_id: "card-rev".to_string(),
        });
        assert_eq!(state.approval_cards[0].status, ApprovalStatus::RolledBack);

        state.approval_cards[1].status = ApprovalStatus::Rejected;
        for (card_id, expected) in [
            ("card-rev", ApprovalStatus::RolledBack),
            ("card-irrev", ApprovalStatus::Rejected),
        ] {
            for posture in [UiPolicyPosture::DryRunOnly, UiPolicyPosture::AllowMutating] {
                state.dispatch(GuapShellAction::SetPolicyPosture(posture));
                state.dispatch(GuapShellAction::ApproveCard {
                    card_id: card_id.to_string(),
                    typed_confirmation: Some("bootloader".to_string()),
                });
                let card = state
                    .approval_cards
                    .iter()
                    .find(|c| c.card_id == card_id)
                    .expect("card present");
                assert_eq!(card.status, expected);
                assert!(
                    state
                        .status_banner
                        .as_deref()
                        .is_some_and(|s| s.contains("is not pending approval"))
                );
            }
        }
    }

    #[test]
    fn table_providers_workbench_host_roundtrips_multiword_quoted_and_backslash_filters() {
        let schema = TableSchema::new(
            "proc_list",
            "Processes",
            vec![
                ColumnDef::new("pid", "PID", ColumnType::Uint),
                ColumnDef::new("path", "Path", ColumnType::Text),
            ],
        );
        let provider: Arc<dyn TableProvider> = Arc::new(crate::provider::InMemoryTableProvider::new(
            "proc_list",
            "Processes",
            schema,
            vec![
                Row::new(
                    1,
                    vec![
                        CellValue::Uint(500),
                        CellValue::Text("C:\\Windows\\System32\\svchost.exe".to_string()),
                    ],
                ),
                Row::new(
                    2,
                    vec![
                        CellValue::Uint(2048),
                        CellValue::Text("C:\\Windows\\System32\\agent.exe".to_string()),
                    ],
                ),
            ],
        ));
        let mut host =
            TableProvidersWorkbenchHost::new("sys2rust", "sys2rust", UiPolicyPosture::ReadOnlyOnly, vec![provider]);

        let filter = r#"pid > 1000 && path contains "C:\\Windows\\System32""#;
        let query = GuapQuery {
            filter_expr: Some(filter.to_string()),
            ..GuapQuery::new()
        };
        let cli = host.build_cli_preview("proc_list", &query, &TargetEnvironment::LiveHost);
        let (parsed_tool, parsed_query, warnings) = host.parse_cli_into_state(&cli).expect("parse preview");
        assert_eq!(parsed_tool, "proc_list");
        assert!(warnings.is_empty());
        assert_eq!(parsed_query.filter_expr.as_deref(), Some(filter));

        let snap = host
            .execute_readonly_table(&parsed_tool, &parsed_query, &TargetEnvironment::LiveHost)
            .expect("filter executes cleanly");
        assert_eq!(snap.data.rows.len(), 1);
        assert_eq!(snap.data.rows[0].id, 2);

        // Single-quoted and --filter= forms also parse cleanly
        let (_, sq_query, _) = host
            .parse_cli_into_state("sys2rust proc_list --filter 'pid > 1000'")
            .expect("single-quoted filter");
        assert_eq!(sq_query.filter_expr.as_deref(), Some("pid > 1000"));

        let (_, eq_query, _) = host
            .parse_cli_into_state("sys2rust proc_list --filter=\"pid > 1000\"")
            .expect("--filter= syntax");
        assert_eq!(eq_query.filter_expr.as_deref(), Some("pid > 1000"));

        // Unterminated quotes and missing --filter argument fail with clear errors
        assert!(
            host.parse_cli_into_state("sys2rust proc_list --filter \"pid > 1000")
                .is_err()
        );
        assert!(host.parse_cli_into_state("sys2rust proc_list --filter").is_err());
    }
}
