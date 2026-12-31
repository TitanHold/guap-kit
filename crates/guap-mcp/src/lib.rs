#![forbid(unsafe_code)]

pub mod rollback;
pub mod schema;

use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use guap_table::{
    FilterExpr, GuapQuery, GuapToolTargetMetadata, SortDirection, TableData, TableError, TableProvider, TableQuery,
    TableSchema,
};
pub use rollback::{RollbackSnapshot, RollbackStore};
pub use schema::validate_against_schema;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use thiserror::Error;

pub mod policy {
    pub use crate::{PolicyGate, PolicyMode};
}

pub const MCP_PROTOCOL_VERSION: &str = "2024-11-05";
pub const MAX_JSONRPC_LINE_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ActionRiskLevel {
    ReadOnly,
    Mutating,
    PrivilegedMutating,
}

impl ActionRiskLevel {
    pub fn is_mutating(self) -> bool {
        matches!(self, Self::Mutating | Self::PrivilegedMutating)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash, Serialize, Deserialize)]
pub enum PolicyMode {
    #[default]
    ReadOnlyOnly,
    DryRunOnly,
    AllowMutating,
}

impl PolicyMode {
    /// Constructs a [`PolicyMode`] from standard CLI flags (`--allow-mutating`, `--dry-run-only`).
    ///
    /// `dry_run_only` takes precedence over `allow_mutating` (fail-safer) so preview-only
    /// invocations can never perform live mutations even if both flags are supplied.
    pub const fn from_flags(allow_mutating: bool, dry_run_only: bool) -> Self {
        if dry_run_only {
            Self::DryRunOnly
        } else if allow_mutating {
            Self::AllowMutating
        } else {
            Self::ReadOnlyOnly
        }
    }

    pub const fn allows_dry_run_preview(self) -> bool {
        matches!(self, Self::DryRunOnly | Self::AllowMutating)
    }

    pub const fn allows_live_mutation(self) -> bool {
        matches!(self, Self::AllowMutating)
    }
}

/// Enforces [`PolicyMode`] transitions and forensic read-only root protection.
#[derive(Debug, Clone, Default)]
pub struct PolicyGate {
    mode: PolicyMode,
    forensic_lock: bool,
    protected_roots: Vec<PathBuf>,
}

impl PolicyGate {
    /// Creates a policy gate initialized with the requested [`PolicyMode`].
    pub fn new(mode: PolicyMode) -> Self {
        Self {
            mode,
            forensic_lock: false,
            protected_roots: Vec::new(),
        }
    }

    /// Creates a forensic-locked gate pinned to [`PolicyMode::ReadOnlyOnly`] with
    /// canonicalized/normalized protected evidence roots.
    pub fn new_forensic_locked(protected_roots: Vec<PathBuf>) -> Self {
        let canonicalized = protected_roots
            .into_iter()
            .map(|p| normalize_protected_root(&p))
            .collect();
        Self {
            mode: PolicyMode::ReadOnlyOnly,
            forensic_lock: true,
            protected_roots: canonicalized,
        }
    }

    /// Enables or disables the forensic lock; enabling immediately forces `ReadOnlyOnly`.
    pub fn with_forensic_lock(mut self, locked: bool) -> Self {
        self.forensic_lock = locked;
        if locked {
            self.mode = PolicyMode::ReadOnlyOnly;
        }
        self
    }

    /// Replaces the protected evidence roots after normalizing each path.
    pub fn with_protected_roots(mut self, roots: Vec<PathBuf>) -> Self {
        self.protected_roots = roots.into_iter().map(|p| normalize_protected_root(&p)).collect();
        self
    }

    pub fn mode(&self) -> PolicyMode {
        self.mode
    }

    pub fn is_forensic_locked(&self) -> bool {
        self.forensic_lock
    }

    pub fn protected_roots(&self) -> &[PathBuf] {
        &self.protected_roots
    }

    /// Returns `true` if transitioning to `desired_mode` is permitted under the active lock state.
    pub const fn is_mode_transition_allowed(&self, desired_mode: PolicyMode) -> bool {
        !self.forensic_lock || matches!(desired_mode, PolicyMode::ReadOnlyOnly)
    }

    /// Updates the active policy mode, returning JSON-RPC `-32003` if forensic lock is active.
    pub fn set_mode(&mut self, desired_mode: PolicyMode) -> Result<(), JsonRpcError> {
        if !self.is_mode_transition_allowed(desired_mode) {
            return Err(
                JsonRpcError::policy_denied("Safety Refusal: Policy is forensic-locked to ReadOnlyOnly.").with_data(
                    json!({
                        "policy_mode": "ReadOnlyOnly",
                        "forensic_lock": true,
                    }),
                ),
            );
        }
        self.mode = desired_mode;
        Ok(())
    }

    /// Returns true if `path` resolves inside any configured protected evidence root.
    pub fn is_protected_path(&self, path: &Path) -> bool {
        self.protected_roots
            .iter()
            .any(|prot| guap_table::is_inside_root(path, prot))
    }

    /// Verifies that none of `target_paths` write into any configured protected evidence root.
    pub fn validate_write_paths(&self, target_paths: &[PathBuf]) -> Result<(), JsonRpcError> {
        if self.protected_roots.is_empty() {
            return Ok(());
        }
        for path in target_paths {
            if guap_table::has_ntfs_ads(path) {
                return Err(JsonRpcError::policy_denied(format!(
                    "Safety Refusal: Write path '{}' contains an NTFS Alternate Data Stream specifier.",
                    path.display()
                ))
                .with_data(json!({
                    "target_path": path.display().to_string(),
                    "policy_mode": format!("{:?}", self.mode),
                    "forensic_lock": self.forensic_lock,
                })));
            }
            if guap_table::has_reserved_windows_device_prefix(path) {
                return Err(JsonRpcError::policy_denied(format!(
                    "Safety Refusal: Write path '{}' uses a reserved Win32/NT device namespace prefix.",
                    path.display()
                ))
                .with_data(json!({
                    "target_path": path.display().to_string(),
                    "policy_mode": format!("{:?}", self.mode),
                    "forensic_lock": self.forensic_lock,
                })));
            }
            if guap_table::has_reserved_windows_device_name(path) {
                return Err(JsonRpcError::policy_denied(format!(
                    "Safety Refusal: Write path '{}' targets a reserved Windows device name.",
                    path.display()
                ))
                .with_data(json!({
                    "target_path": path.display().to_string(),
                    "policy_mode": format!("{:?}", self.mode),
                    "forensic_lock": self.forensic_lock,
                })));
            }
            for prot in &self.protected_roots {
                match guap_table::try_is_inside_root(path, prot) {
                    Ok(false) => {}
                    Ok(true) => {
                        return Err(JsonRpcError::policy_denied(format!(
                            "Safety Refusal: Write access to protected evidence root '{}' is blocked.",
                            path.display()
                        ))
                        .with_data(json!({
                            "target_path": path.display().to_string(),
                            "policy_mode": format!("{:?}", self.mode),
                            "forensic_lock": self.forensic_lock,
                        })));
                    }
                    Err(err) => {
                        return Err(JsonRpcError::policy_denied(format!(
                            "Safety Refusal: Cannot verify write path '{}' outside protected evidence root ({err}).",
                            path.display()
                        ))
                        .with_data(json!({
                            "target_path": path.display().to_string(),
                            "resolution_error": err.to_string(),
                            "policy_mode": format!("{:?}", self.mode),
                            "forensic_lock": self.forensic_lock,
                        })));
                    }
                }
            }
        }
        Ok(())
    }

    /// Validates tool target metadata and write target paths against the active policy gate.
    pub fn validate_execution(
        &self,
        meta: &GuapToolTargetMetadata,
        target_paths: &[PathBuf],
    ) -> Result<(), JsonRpcError> {
        if self.mode == PolicyMode::ReadOnlyOnly && meta.is_mutating {
            return Err(JsonRpcError::policy_denied(
                "Safety Refusal: Mutating tools are strictly prohibited in ReadOnlyOnly mode.",
            )
            .with_data(json!({
                "policy_mode": "ReadOnlyOnly",
                "forensic_lock": self.forensic_lock,
            })));
        }
        self.validate_write_paths(target_paths)
    }
}

fn normalize_protected_root(path: &Path) -> PathBuf {
    if path.as_os_str().is_empty() {
        PathBuf::new()
    } else {
        guap_table::path_guard::canonicalize_or_normalize(path)
    }
}

#[derive(Debug, Error)]
pub enum McpToolError {
    #[error("invalid parameters: {0}")]
    InvalidParams(String),

    #[error("policy denied: {0}")]
    PolicyDenied(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("execution failed: {0}")]
    ExecutionFailed(String),

    #[error("table query error: {0}")]
    Table(#[from] TableError),

    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonRpcError {
    pub code: i32,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

impl JsonRpcError {
    pub const PARSE_ERROR: i32 = -32700;
    pub const INVALID_REQUEST: i32 = -32600;
    pub const METHOD_NOT_FOUND: i32 = -32601;
    pub const INVALID_PARAMS: i32 = -32602;
    pub const INTERNAL_ERROR: i32 = -32603;
    pub const POLICY_DENIED: i32 = -32003;

    pub fn new(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            data: None,
        }
    }

    pub fn with_data(mut self, data: Value) -> Self {
        self.data = Some(data);
        self
    }

    pub fn parse_error(message: impl Into<String>) -> Self {
        Self::new(Self::PARSE_ERROR, message)
    }

    pub fn invalid_request(message: impl Into<String>) -> Self {
        Self::new(Self::INVALID_REQUEST, message)
    }

    pub fn method_not_found(message: impl Into<String>) -> Self {
        Self::new(Self::METHOD_NOT_FOUND, message)
    }

    pub fn invalid_params(message: impl Into<String>) -> Self {
        Self::new(Self::INVALID_PARAMS, message)
    }

    pub fn internal_error(message: impl Into<String>) -> Self {
        Self::new(Self::INTERNAL_ERROR, message)
    }

    pub fn policy_denied(message: impl Into<String>) -> Self {
        Self::new(Self::POLICY_DENIED, message)
    }
}

impl From<McpToolError> for JsonRpcError {
    fn from(err: McpToolError) -> Self {
        match err {
            McpToolError::InvalidParams(msg) => Self::invalid_params(msg),
            McpToolError::PolicyDenied(msg) => Self::policy_denied(msg),
            McpToolError::NotFound(msg) => Self::method_not_found(msg),
            McpToolError::ExecutionFailed(msg) => Self::internal_error(msg),
            McpToolError::Table(e) => match e {
                TableError::InvalidColumn(_)
                | TableError::InvalidColumnIndex(_)
                | TableError::InvalidRegex(_)
                | TableError::QueryParse(_)
                | TableError::InvalidKeyColumns(_)
                | TableError::SchemaMismatch(_) => Self::invalid_params(e.to_string()),
                TableError::Provider(msg) => Self::internal_error(msg),
            },
            McpToolError::Serialization(e) => Self::internal_error(e.to_string()),
        }
    }
}

pub trait ActionCommand: Send + Sync {
    fn command_id(&self) -> &'static str;
    fn description(&self) -> &'static str;
    fn risk_level(&self) -> ActionRiskLevel;
    fn input_schema(&self) -> Value;
    fn execute(&self, args: &Value, dry_run: bool) -> Result<Value, McpToolError>;

    fn supports_rollback(&self) -> bool {
        false
    }

    fn rollback(&self, _snapshot: &RollbackSnapshot, _dry_run: bool) -> Result<Value, McpToolError> {
        Err(McpToolError::ExecutionFailed(format!(
            "action '{}' does not implement automated rollback",
            self.command_id()
        )))
    }

    /// Declares write-target paths from `args` beyond the built-in parameter scanner.
    ///
    /// Existing implementors inherit an empty default for backwards compatibility.
    fn write_target_paths(&self, _args: &Value) -> Vec<PathBuf> {
        Vec::new()
    }

    /// Declares write-target paths from `snapshot` beyond the built-in state scanner.
    ///
    /// Existing implementors inherit an empty default for backwards compatibility.
    fn rollback_target_paths(&self, _snapshot: &RollbackSnapshot) -> Vec<PathBuf> {
        Vec::new()
    }
}

pub struct McpServerRegistry {
    server_name: String,
    server_version: String,
    gate: PolicyGate,
    tables: BTreeMap<String, Arc<dyn TableProvider>>,
    actions: BTreeMap<String, Arc<dyn ActionCommand>>,
    issued_snapshots: std::sync::Mutex<BTreeMap<String, RollbackSnapshot>>,
    rollback_store: Arc<RollbackStore>,
}

impl Default for McpServerRegistry {
    fn default() -> Self {
        Self::new(PolicyMode::ReadOnlyOnly)
    }
}

impl McpServerRegistry {
    pub fn new(policy: PolicyMode) -> Self {
        Self {
            server_name: "guap-mcp".to_string(),
            server_version: env!("CARGO_PKG_VERSION").to_string(),
            gate: PolicyGate::new(policy),
            tables: BTreeMap::new(),
            actions: BTreeMap::new(),
            issued_snapshots: std::sync::Mutex::new(BTreeMap::new()),
            rollback_store: Arc::new(RollbackStore::in_memory()),
        }
    }

    /// Creates a forensic-locked MCP registry enforcing `ReadOnlyOnly` and write-root protection.
    pub fn new_forensic_locked(protected_roots: Vec<PathBuf>) -> Self {
        Self {
            server_name: "guap-mcp".to_string(),
            server_version: env!("CARGO_PKG_VERSION").to_string(),
            gate: PolicyGate::new_forensic_locked(protected_roots),
            tables: BTreeMap::new(),
            actions: BTreeMap::new(),
            issued_snapshots: std::sync::Mutex::new(BTreeMap::new()),
            rollback_store: Arc::new(RollbackStore::in_memory()),
        }
    }

    /// Attaches a [`RollbackStore`] (such as [`RollbackStore::with_dir`]) so server-issued
    /// rollback snapshots persist across processes and are atomically single-use.
    pub fn with_rollback_store(mut self, rollback_store: Arc<RollbackStore>) -> Self {
        self.rollback_store = rollback_store;
        self
    }

    /// Explicitly registers a trusted server-side [`RollbackSnapshot`] (for example, reloaded
    /// from a verified [`RollbackStore`]) so live `guap/rollback` may authenticate it.
    pub fn register_issued_snapshot(&self, snapshot: RollbackSnapshot) {
        if snapshot.restorable && !snapshot.snapshot_id.trim().is_empty() {
            if self.rollback_store.storage_dir().is_some()
                && let Err(err) = self.rollback_store.record(snapshot.clone())
            {
                tracing::warn!(
                    snapshot_id = %snapshot.snapshot_id,
                    error = %err,
                    "failed persisting issued rollback snapshot to rollback store"
                );
                return;
            }
            let mut guard = self
                .issued_snapshots
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.insert(snapshot.snapshot_id.clone(), snapshot);
        }
    }

    fn capture_issued_snapshot_from_result(&self, expected_action: &str, result: &Value) {
        let candidate = result
            .get("rollback_snapshot")
            .or_else(|| result.pointer("/structuredContent/rollback_snapshot"));
        if let Some(val) = candidate
            && let Ok(snap) = serde_json::from_value::<RollbackSnapshot>(val.clone())
            && snap.action == expected_action
        {
            self.register_issued_snapshot(snap);
        }
    }

    pub fn with_server_info(mut self, name: impl Into<String>, version: impl Into<String>) -> Self {
        self.server_name = name.into();
        self.server_version = version.into();
        self
    }

    pub fn with_forensic_lock(mut self, locked: bool) -> Self {
        self.gate = self.gate.with_forensic_lock(locked);
        self
    }

    pub fn with_protected_roots(mut self, roots: Vec<PathBuf>) -> Self {
        self.gate = self.gate.with_protected_roots(roots);
        self
    }

    pub fn policy(&self) -> PolicyMode {
        self.gate.mode()
    }

    pub fn is_forensic_locked(&self) -> bool {
        self.gate.is_forensic_locked()
    }

    pub fn protected_roots(&self) -> &[PathBuf] {
        self.gate.protected_roots()
    }

    pub fn policy_gate(&self) -> &PolicyGate {
        &self.gate
    }

    /// Attempts to change policy mode, refusing escalation with `-32003` when forensic-locked.
    pub fn try_set_policy(&mut self, policy: PolicyMode) -> Result<(), JsonRpcError> {
        self.gate.set_mode(policy)
    }

    pub fn set_policy(&mut self, policy: PolicyMode) {
        if let Err(err) = self.gate.set_mode(policy) {
            tracing::warn!(error = %err.message, "refused policy escalation while forensic_lock is active");
        }
    }

    /// Registers a [`TableProvider`], refusing to shadow an existing action or duplicate table name.
    ///
    /// Use [`Self::try_register_table`] when the caller wants an explicit `Result` on collision.
    pub fn register_table(&mut self, provider: Arc<dyn TableProvider>) {
        if let Err(err) = self.try_register_table(provider) {
            tracing::warn!(error = %err, "ignoring duplicate/shadowing table registration");
        }
    }

    /// Fallibly registers a [`TableProvider`], returning an error if `provider.tool_id()`
    /// already exists in either the table or action registry.
    pub fn try_register_table(&mut self, provider: Arc<dyn TableProvider>) -> Result<(), McpToolError> {
        let name = provider.tool_id();
        if self.tables.contains_key(name) || self.actions.contains_key(name) {
            return Err(McpToolError::InvalidParams(format!(
                "duplicate tool registration: '{name}' is already registered"
            )));
        }
        self.tables.insert(name.to_string(), provider);
        Ok(())
    }

    /// Registers an [`ActionCommand`], refusing to shadow an existing table or duplicate action name.
    ///
    /// Use [`Self::try_register_action`] when the caller wants an explicit `Result` on collision.
    pub fn register_action(&mut self, action: Arc<dyn ActionCommand>) {
        if let Err(err) = self.try_register_action(action) {
            tracing::warn!(error = %err, "ignoring duplicate/shadowing action registration");
        }
    }

    /// Fallibly registers an [`ActionCommand`], returning an error if `action.command_id()`
    /// already exists in either the action or table registry.
    pub fn try_register_action(&mut self, action: Arc<dyn ActionCommand>) -> Result<(), McpToolError> {
        let name = action.command_id();
        if self.actions.contains_key(name) || self.tables.contains_key(name) {
            return Err(McpToolError::InvalidParams(format!(
                "duplicate tool registration: '{name}' is already registered"
            )));
        }
        self.actions.insert(name.to_string(), action);
        Ok(())
    }

    pub fn list_tools(&self) -> Value {
        let mut tools = Vec::with_capacity(self.tables.len() + self.actions.len());

        for (name, provider) in &self.tables {
            let schema = provider.schema();
            let read_only = provider.is_read_only();
            tools.push(json!({
                "name": name,
                "description": provider.description(),
                "annotations": {
                    "readOnlyHint": read_only,
                    "destructiveHint": !read_only,
                },
                "inputSchema": table_input_schema(&schema, read_only),
            }));
        }

        for (name, action) in &self.actions {
            let risk = action.risk_level();
            let mut input_schema = action.input_schema();
            ensure_action_schema_properties(&mut input_schema, risk);
            tools.push(json!({
                "name": name,
                "description": action.description(),
                "annotations": {
                    "readOnlyHint": risk == ActionRiskLevel::ReadOnly,
                    "destructiveHint": risk.is_mutating(),
                },
                "inputSchema": input_schema,
            }));
        }

        Value::Array(tools)
    }

    pub fn dispatch(&self, name: &str, args: &Value) -> Result<Value, JsonRpcError> {
        let normalized_args = match args {
            Value::Null => Value::Object(Map::new()),
            Value::Object(_) => args.clone(),
            _ => {
                return Err(JsonRpcError::invalid_params(
                    "tool arguments must be a JSON object or null",
                ));
            }
        };

        if let Some(provider) = self.tables.get(name) {
            if !provider.is_read_only() {
                self.enforce_mutating_gate(name, &normalized_args, false)?;
            }
            if !self.gate.protected_roots().is_empty() {
                let write_paths = extract_write_target_paths(&normalized_args, !provider.is_read_only());
                self.gate.validate_write_paths(&write_paths)?;
            }
            let schema = provider.schema();
            let input_schema = table_input_schema(&schema, provider.is_read_only());
            validate_against_schema(&input_schema, &normalized_args).map_err(JsonRpcError::from)?;
            let query = parse_table_query(&schema, &normalized_args)?;
            let data = provider.query(&query).map_err(McpToolError::from)?;
            return Ok(serialize_table_data(&data));
        }

        if let Some(action) = self.actions.get(name) {
            let is_mutating = action.risk_level().is_mutating();
            if is_mutating && (self.gate.is_forensic_locked() || self.policy() == PolicyMode::ReadOnlyOnly) {
                return Err(JsonRpcError::policy_denied(format!(
                    "SAFETY REFUSAL: tool '{name}' is mutating and blocked under ReadOnlyOnly/forensic_lock policy"
                )));
            }
            let mut augmented_schema = action.input_schema();
            if !self.gate.protected_roots().is_empty() {
                let mut write_paths = extract_write_target_paths(&normalized_args, is_mutating);
                extract_schema_declared_write_paths(&augmented_schema, &normalized_args, &mut write_paths);
                write_paths.extend(action.write_target_paths(&normalized_args));
                self.gate.validate_write_paths(&write_paths)?;
            }
            if is_mutating
                && self.policy() == PolicyMode::DryRunOnly
                && normalized_args.get("dry_run").and_then(Value::as_bool) != Some(true)
            {
                return Err(JsonRpcError::policy_denied(format!(
                    "SAFETY REFUSAL: tool '{name}' requires dry_run=true under DryRunOnly policy"
                )));
            }
            let dry_run = parse_optional_bool(&normalized_args, "dry_run")?;
            if is_mutating {
                self.enforce_mutating_gate(name, &normalized_args, dry_run)?;
            }
            ensure_action_schema_properties(&mut augmented_schema, action.risk_level());
            validate_against_schema(&augmented_schema, &normalized_args).map_err(JsonRpcError::from)?;
            let mut exec_args = normalized_args;
            if (dry_run || self.policy() != PolicyMode::AllowMutating)
                && let Some(obj) = exec_args.as_object_mut()
            {
                obj.remove("confirm_destructive");
            }
            let result = action.execute(&exec_args, dry_run).map_err(JsonRpcError::from)?;
            if !dry_run && is_mutating && action.supports_rollback() {
                self.capture_issued_snapshot_from_result(action.command_id(), &result);
            }
            return Ok(result);
        }

        Err(JsonRpcError::method_not_found(format!("unknown tool '{name}'")))
    }

    pub fn dispatch_rollback(&self, params: &Value) -> Result<Value, JsonRpcError> {
        if self.gate.is_forensic_locked() || self.policy() == PolicyMode::ReadOnlyOnly {
            return Err(JsonRpcError::policy_denied(
                "SAFETY REFUSAL: guap/rollback is blocked under ReadOnlyOnly/forensic_lock policy",
            ));
        }
        if self.policy() == PolicyMode::DryRunOnly && params.get("dry_run").and_then(Value::as_bool) != Some(true) {
            return Err(JsonRpcError::policy_denied(
                "SAFETY REFUSAL: guap/rollback requires dry_run=true under DryRunOnly policy",
            ));
        }
        let Some(params_obj) = params.as_object() else {
            return Err(JsonRpcError::invalid_params("guap/rollback requires a 'params' object"));
        };
        let Some(snapshot_val) = params_obj.get("snapshot") else {
            return Err(JsonRpcError::invalid_params("guap/rollback requires 'params.snapshot'"));
        };
        let snapshot: RollbackSnapshot = serde_json::from_value(snapshot_val.clone())
            .map_err(|e| JsonRpcError::invalid_params(format!("invalid rollback snapshot: {e}")))?;
        if snapshot.action.trim().is_empty() {
            return Err(JsonRpcError::invalid_params(
                "rollback snapshot 'action' must not be empty",
            ));
        }
        if !snapshot.restorable {
            return Err(JsonRpcError::invalid_params(format!(
                "rollback snapshot '{}' for action '{}' is marked non-restorable",
                snapshot.snapshot_id, snapshot.action
            )));
        }
        let dry_run = parse_optional_bool(params, "dry_run")?;
        self.enforce_mutating_gate(&snapshot.action, params, dry_run)?;

        if !self.gate.protected_roots().is_empty() {
            let mut write_paths = Vec::new();
            if !snapshot.target.trim().is_empty() {
                write_paths.push(PathBuf::from(&snapshot.target));
            }
            collect_rollback_state_paths(&snapshot.before_state, &mut write_paths);
            self.gate.validate_write_paths(&write_paths)?;
        }

        let Some(action) = self.actions.get(&snapshot.action) else {
            return Err(JsonRpcError::method_not_found(format!(
                "unknown rollback action '{}'",
                snapshot.action
            )));
        };

        if !action.supports_rollback() {
            return Err(JsonRpcError::from(McpToolError::ExecutionFailed(format!(
                "action '{}' does not implement automated rollback",
                action.command_id()
            ))));
        }

        if !self.gate.protected_roots().is_empty() {
            let declared_paths = action.rollback_target_paths(&snapshot);
            if !declared_paths.is_empty() {
                self.gate.validate_write_paths(&declared_paths)?;
            }
        }

        if !dry_run {
            let mut guard = self
                .issued_snapshots
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            // Atomically consume the server-issued snapshot before releasing the lock so two
            // concurrent live rollback requests (within this process or across processes when a
            // directory-backed RollbackStore is attached) can never replay the same snapshot.
            let verified = if self.rollback_store.storage_dir().is_some() {
                let mem_ok = guard
                    .get(&snapshot.snapshot_id)
                    .is_none_or(|recorded| recorded == &snapshot);
                if !mem_ok {
                    false
                } else {
                    let consumed = self.rollback_store.consume_if_matches(&snapshot).map_err(|err| {
                        JsonRpcError::policy_denied(format!(
                            "SAFETY REFUSAL: failed verifying persisted rollback snapshot '{}': {err}",
                            snapshot.snapshot_id
                        ))
                    })?;
                    if consumed {
                        guard.remove(&snapshot.snapshot_id);
                    }
                    consumed
                }
            } else {
                let ok = guard
                    .get(&snapshot.snapshot_id)
                    .is_some_and(|recorded| recorded == &snapshot);
                if ok {
                    guard.remove(&snapshot.snapshot_id);
                }
                ok
            };
            if !verified {
                return Err(JsonRpcError::policy_denied(format!(
                    "SAFETY REFUSAL: rollback snapshot '{}' was not issued by this server or was modified",
                    snapshot.snapshot_id
                )));
            }
        }

        action.rollback(&snapshot, dry_run).map_err(JsonRpcError::from)
    }

    fn enforce_mutating_gate(&self, tool_name: &str, args: &Value, dry_run: bool) -> Result<(), JsonRpcError> {
        if self.gate.is_forensic_locked() {
            return Err(JsonRpcError::policy_denied(format!(
                "SAFETY REFUSAL: tool '{tool_name}' is mutating and blocked by forensic_lock"
            )));
        }
        match self.policy() {
            PolicyMode::ReadOnlyOnly => Err(JsonRpcError::policy_denied(format!(
                "SAFETY REFUSAL: tool '{tool_name}' is mutating and blocked under ReadOnlyOnly policy"
            ))),
            PolicyMode::DryRunOnly => {
                if dry_run {
                    Ok(())
                } else {
                    Err(JsonRpcError::policy_denied(format!(
                        "SAFETY REFUSAL: tool '{tool_name}' requires dry_run=true under DryRunOnly policy"
                    )))
                }
            }
            PolicyMode::AllowMutating => {
                if dry_run {
                    return Ok(());
                }
                let confirmed = parse_optional_bool(args, "confirm_destructive")?;
                if confirmed {
                    Ok(())
                } else {
                    Err(JsonRpcError::policy_denied(format!(
                        "SAFETY REFUSAL: tool '{tool_name}' requires confirm_destructive=true under AllowMutating policy"
                    )))
                }
            }
        }
    }

    pub fn handle_jsonrpc_request(&self, req: &Value) -> Option<Value> {
        let Some(obj) = req.as_object() else {
            return Some(jsonrpc_error_response(
                Value::Null,
                JsonRpcError::invalid_request("Invalid Request: expected JSON object"),
            ));
        };

        let has_id = obj.contains_key("id");
        let id = obj.get("id").cloned().unwrap_or(Value::Null);
        if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
            return Some(jsonrpc_error_response(
                id,
                JsonRpcError::invalid_request("missing or invalid jsonrpc version; expected \"2.0\""),
            ));
        }

        let Some(method) = obj.get("method").and_then(Value::as_str) else {
            return Some(jsonrpc_error_response(
                id,
                JsonRpcError::invalid_request("Invalid Request: missing string 'method'"),
            ));
        };

        // Per JSON-RPC 2.0 Section 4.1, a Notification is any request object without an "id" member.
        if !has_id {
            return None;
        }

        match method {
            "ping" => Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {}
            })),
            "initialize" => Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {
                        "tools": {},
                        "experimental": {
                            "guapRollback": true
                        }
                    },
                    "serverInfo": {
                        "name": self.server_name,
                        "version": self.server_version
                    }
                }
            })),
            "tools/list" => Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "tools": self.list_tools()
                }
            })),
            "tools/call" => {
                let Some(params) = obj.get("params").and_then(Value::as_object) else {
                    return Some(jsonrpc_error_response(
                        id,
                        JsonRpcError::invalid_params("tools/call requires a 'params' object"),
                    ));
                };
                let Some(tool_name) = params.get("name").and_then(Value::as_str) else {
                    return Some(jsonrpc_error_response(
                        id,
                        JsonRpcError::invalid_params("tools/call requires string 'params.name'"),
                    ));
                };
                let arguments = params.get("arguments").unwrap_or(&Value::Null);
                match self.dispatch(tool_name, arguments) {
                    Ok(value) => {
                        let text = serde_json::to_string_pretty(&value).unwrap_or_else(|_| value.to_string());
                        Some(json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "content": [
                                    {
                                        "type": "text",
                                        "text": text
                                    }
                                ],
                                "isError": false
                            }
                        }))
                    }
                    Err(rpc_err) => Some(jsonrpc_error_response(id, rpc_err)),
                }
            }
            "guap/rollback" => {
                let params = obj.get("params").unwrap_or(&Value::Null);
                match self.dispatch_rollback(params) {
                    Ok(value) => {
                        let text = serde_json::to_string_pretty(&value).unwrap_or_else(|_| value.to_string());
                        Some(json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "content": [
                                    {
                                        "type": "text",
                                        "text": text
                                    }
                                ],
                                "structuredContent": value,
                                "isError": false
                            }
                        }))
                    }
                    Err(rpc_err) => Some(jsonrpc_error_response(id, rpc_err)),
                }
            }
            other => Some(jsonrpc_error_response(
                id,
                JsonRpcError::method_not_found(format!("Method not found: '{other}'")),
            )),
        }
    }

    pub fn handle_line(&self, line: &str) -> Option<Value> {
        if line.len() > MAX_JSONRPC_LINE_BYTES {
            return Some(jsonrpc_error_response(
                Value::Null,
                JsonRpcError::invalid_request(format!(
                    "JSON-RPC request line exceeds maximum allowed length of {MAX_JSONRPC_LINE_BYTES} bytes"
                )),
            ));
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return None;
        }
        match serde_json::from_str::<Value>(trimmed) {
            Ok(req) => self.handle_jsonrpc_request(&req),
            Err(err) => Some(jsonrpc_error_response(
                Value::Null,
                JsonRpcError::parse_error(format!("Parse error: {err}")),
            )),
        }
    }

    pub fn serve_reader_writer<R: BufRead, W: Write>(&self, reader: R, writer: W) -> anyhow::Result<()> {
        self.serve_reader_writer_with_limit(reader, writer, MAX_JSONRPC_LINE_BYTES)
    }

    pub fn serve_reader_writer_with_limit<R: BufRead, W: Write>(
        &self,
        mut reader: R,
        mut writer: W,
        max_line_bytes: usize,
    ) -> anyhow::Result<()> {
        loop {
            match read_bounded_line(&mut reader, max_line_bytes)? {
                BoundedLine::Eof => break,
                BoundedLine::TooLong => {
                    let resp = jsonrpc_error_response(
                        Value::Null,
                        JsonRpcError::invalid_request(format!(
                            "JSON-RPC request line exceeds maximum allowed length of {max_line_bytes} bytes"
                        )),
                    );
                    let encoded = serde_json::to_string(&resp)?;
                    writeln!(writer, "{encoded}")?;
                    writer.flush()?;
                }
                BoundedLine::Line(line) => {
                    if let Some(resp) = self.handle_line(&line) {
                        let encoded = serde_json::to_string(&resp)?;
                        writeln!(writer, "{encoded}")?;
                        writer.flush()?;
                    }
                }
            }
        }
        Ok(())
    }

    pub fn serve_stdio(&self) -> anyhow::Result<()> {
        tracing::info!(
            server = %self.server_name,
            version = %self.server_version,
            policy = ?self.policy(),
            forensic_lock = self.gate.is_forensic_locked(),
            "starting MCP stdio server"
        );
        let stdin = io::stdin();
        let stdout = io::stdout();
        self.serve_reader_writer(stdin.lock(), stdout.lock())
    }
}

fn extract_write_target_paths(args: &Value, include_generic_path: bool) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    collect_write_target_paths_recursive(args, include_generic_path, &mut paths);
    paths
}

fn extract_schema_declared_write_paths(schema: &Value, args: &Value, out: &mut Vec<PathBuf>) {
    let (Some(schema_obj), Some(args_obj)) = (schema.as_object(), args.as_object()) else {
        return;
    };
    let Some(props) = schema_obj.get("properties").and_then(Value::as_object) else {
        return;
    };
    for (key, prop_schema) in props {
        let Some(arg_val) = args_obj.get(key) else {
            continue;
        };
        let is_declared_write = prop_schema.get("x-guap-write-path").and_then(Value::as_bool) == Some(true)
            || prop_schema.get("x-write-path").and_then(Value::as_bool) == Some(true);
        if is_declared_write {
            collect_path_values(Some(arg_val), out);
        }
        if arg_val.is_object() {
            extract_schema_declared_write_paths(prop_schema, arg_val, out);
        } else if let Some(items_schema) = prop_schema.get("items")
            && let Some(arr) = arg_val.as_array()
        {
            for item in arr {
                if item.is_object() {
                    extract_schema_declared_write_paths(items_schema, item, out);
                }
            }
        }
    }
}

fn collect_extra_args_paths(value: &Value, out: &mut Vec<PathBuf>) {
    const SWITCH_PREFIXES: &[&str] = &[
        "/LOG:",
        "/LOG+:",
        "/UNILOG:",
        "/UNILOG+:",
        "/SAVE:",
        "/JOB:",
        "/SD:",
        "/DD:",
        "-LOG:",
        "-LOG+:",
        "-UNILOG:",
        "-UNILOG+:",
        "-SAVE:",
        "-JOB:",
        "-SD:",
        "-DD:",
    ];
    let inspect_str = |raw: &str, out: &mut Vec<PathBuf>| {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return;
        }
        let upper = trimmed.to_ascii_uppercase();
        for prefix in SWITCH_PREFIXES {
            if upper.starts_with(prefix) {
                let path_part = trimmed[prefix.len()..].trim().trim_matches('"');
                if !path_part.is_empty() {
                    out.push(PathBuf::from(path_part));
                }
                return;
            }
        }
    };
    match value {
        Value::String(s) => inspect_str(s, out),
        Value::Array(arr) => {
            for item in arr {
                if let Some(s) = item.as_str() {
                    inspect_str(s, out);
                }
            }
        }
        _ => {}
    }
}

fn collect_write_target_paths_recursive(value: &Value, include_generic_path: bool, out: &mut Vec<PathBuf>) {
    const WRITE_KEYS: &[&str] = &[
        "output",
        "output_path",
        "output_dir",
        "output_manifest",
        "output_csv",
        "export_path",
        "extract_dir",
        "copy_out_dir",
        "custody_dir",
        "dest",
        "destination",
        "destination_dir",
        "target_path",
        "targets",
        "file_path",
        "paths",
        "report_path",
        "out",
        "out_dir",
        "inifile",
        "shortcut",
        "shortcut_path",
        "shortcut_paths",
        "lnk_path",
        "load_job",
        "save_job",
        "log_path",
        "root",
        "mount_point",
        "db_path",
        "store_dir",
        "checkpoint_file",
        "timeline_output",
    ];
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                if WRITE_KEYS.contains(&k.as_str()) || (include_generic_path && k == "path") {
                    collect_path_values(Some(v), out);
                } else if k == "extra_args" {
                    collect_extra_args_paths(v, out);
                }
                if v.is_object() || v.is_array() {
                    collect_write_target_paths_recursive(v, include_generic_path, out);
                }
            }
        }
        Value::Array(arr) => {
            for item in arr {
                if item.is_object() || item.is_array() {
                    collect_write_target_paths_recursive(item, include_generic_path, out);
                }
            }
        }
        _ => {}
    }
}

fn collect_path_values(value: Option<&Value>, out: &mut Vec<PathBuf>) {
    match value {
        Some(Value::String(s)) if !s.trim().is_empty() => out.push(PathBuf::from(s)),
        Some(Value::Array(arr)) => {
            for item in arr {
                if let Some(s) = item.as_str()
                    && !s.trim().is_empty()
                {
                    out.push(PathBuf::from(s));
                }
            }
        }
        _ => {}
    }
}

fn collect_rollback_state_paths(value: &Value, out: &mut Vec<PathBuf>) {
    const ROLLBACK_PATH_KEYS: &[&str] = &[
        "output",
        "output_path",
        "output_dir",
        "output_manifest",
        "output_csv",
        "export_path",
        "extract_dir",
        "copy_out_dir",
        "custody_dir",
        "dest",
        "destination",
        "destination_dir",
        "target_path",
        "targets",
        "report_path",
        "out",
        "out_dir",
        "path",
        "paths",
        "file_path",
        "inifile",
        "shortcut",
        "shortcut_path",
        "shortcut_paths",
        "lnk_path",
        "load_job",
        "save_job",
        "log_path",
        "root",
        "mount_point",
        "db_path",
        "store_dir",
        "checkpoint_file",
        "timeline_output",
    ];
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                if ROLLBACK_PATH_KEYS.contains(&k.as_str()) {
                    collect_path_values(Some(v), out);
                } else if k == "extra_args" {
                    collect_extra_args_paths(v, out);
                }
                collect_rollback_state_paths(v, out);
            }
        }
        Value::Array(arr) => {
            for item in arr {
                collect_rollback_state_paths(item, out);
            }
        }
        _ => {}
    }
}

enum BoundedLine {
    Eof,
    Line(String),
    TooLong,
}

fn read_bounded_line<R: BufRead>(reader: &mut R, max_bytes: usize) -> io::Result<BoundedLine> {
    let mut buf = Vec::new();
    let mut exceeded = false;
    let mut saw_any = false;

    loop {
        let available = match reader.fill_buf() {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        };
        if available.is_empty() {
            break;
        }
        saw_any = true;

        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            let chunk = &available[..nl_pos];
            if !exceeded {
                if buf.len().saturating_add(chunk.len()) > max_bytes {
                    exceeded = true;
                    buf.clear();
                } else {
                    buf.extend_from_slice(chunk);
                }
            }
            reader.consume(nl_pos + 1);
            if exceeded {
                return Ok(BoundedLine::TooLong);
            }
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
            let line = String::from_utf8(buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            return Ok(BoundedLine::Line(line));
        }

        let take_len = available.len();
        if !exceeded {
            if buf.len().saturating_add(take_len) > max_bytes {
                exceeded = true;
                buf.clear();
            } else {
                buf.extend_from_slice(available);
            }
        }
        reader.consume(take_len);
    }

    if !saw_any {
        return Ok(BoundedLine::Eof);
    }
    if exceeded {
        return Ok(BoundedLine::TooLong);
    }
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    let line = String::from_utf8(buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    Ok(BoundedLine::Line(line))
}

fn parse_optional_bool(args: &Value, field: &str) -> Result<bool, JsonRpcError> {
    match args.get(field) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(JsonRpcError::invalid_params(format!("'{field}' must be a boolean"))),
    }
}

fn jsonrpc_error_response(id: Value, err: JsonRpcError) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": err
    })
}

fn ensure_action_schema_properties(schema: &mut Value, risk: ActionRiskLevel) {
    if !schema.is_object() {
        *schema = json!({
            "type": "object",
            "properties": {}
        });
    }
    let obj = schema.as_object_mut().expect("object checked above");
    obj.entry("type").or_insert_with(|| json!("object"));
    let props = obj.entry("properties").or_insert_with(|| Value::Object(Map::new()));
    if !props.is_object() {
        *props = Value::Object(Map::new());
    }
    let props_map = props.as_object_mut().expect("object checked above");
    props_map.entry("dry_run").or_insert_with(|| {
        json!({
            "type": "boolean",
            "description": "Preview action without applying changes",
            "default": false
        })
    });
    if risk.is_mutating() {
        props_map.entry("confirm_destructive").or_insert_with(|| {
            json!({
                "type": "boolean",
                "description": "Must be true to permit mutating or destructive execution",
                "default": false
            })
        });
    }
}

fn table_input_schema(schema: &TableSchema, read_only: bool) -> Value {
    let col_ids: Vec<Value> = schema.columns.iter().map(|c| Value::String(c.id.clone())).collect();
    let mut properties = Map::new();
    properties.insert(
        "filter".to_string(),
        json!({
            "description": "Filter expression string (GuapQuery syntax) or structured FilterExpr object",
        }),
    );
    properties.insert(
        "sort".to_string(),
        json!({
            "type": ["string", "array"],
            "description": "Sort spec string (e.g. 'col:desc,-other') or array [{ column, direction }]",
            "items": {
                "type": "object",
                "properties": {
                    "column": { "type": "string", "enum": col_ids },
                    "direction": { "type": "string", "enum": ["asc", "desc"] }
                },
                "required": ["column"]
            }
        }),
    );
    properties.insert(
        "columns".to_string(),
        json!({
            "type": "array",
            "description": "Optional projected column IDs",
            "items": { "type": "string", "enum": col_ids }
        }),
    );
    properties.insert(
        "offset".to_string(),
        json!({
            "type": "integer",
            "minimum": 0,
            "default": 0
        }),
    );
    properties.insert(
        "limit".to_string(),
        json!({
            "type": "integer",
            "minimum": 1
        }),
    );
    if !read_only {
        properties.insert(
            "confirm_destructive".to_string(),
            json!({
                "type": "boolean",
                "description": "Must be true to permit mutating or destructive execution",
                "default": false
            }),
        );
    }
    json!({
        "type": "object",
        "properties": Value::Object(properties),
        "additionalProperties": false
    })
}

fn parse_table_query(schema: &TableSchema, args: &Value) -> Result<TableQuery, JsonRpcError> {
    let Some(obj) = args.as_object() else {
        return Err(JsonRpcError::invalid_params("expected object arguments"));
    };

    let filter = match obj.get("filter") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            if s.trim().is_empty() {
                None
            } else {
                Some(GuapQuery::parse_filter(s).map_err(McpToolError::from)?)
            }
        }
        Some(other) => {
            let expr: FilterExpr = serde_json::from_value(other.clone())
                .map_err(|e| JsonRpcError::invalid_params(format!("invalid filter object: {e}")))?;
            Some(expr)
        }
    };

    let sort = match obj.get("sort") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::String(spec)) => {
            let parsed = GuapQuery::parse_sort(spec).map_err(McpToolError::from)?;
            let mut resolved = Vec::with_capacity(parsed.len());
            for (col, dir) in parsed {
                let idx = schema
                    .column_index(&col)
                    .ok_or_else(|| JsonRpcError::invalid_params(format!("invalid sort column '{col}'")))?;
                resolved.push((idx, dir));
            }
            resolved
        }
        Some(Value::Array(items)) => {
            let mut resolved = Vec::with_capacity(items.len());
            for item in items {
                let Some(item_obj) = item.as_object() else {
                    return Err(JsonRpcError::invalid_params(
                        "sort entries must be { column, direction } objects",
                    ));
                };
                let Some(col) = item_obj.get("column").and_then(Value::as_str) else {
                    return Err(JsonRpcError::invalid_params("sort entry missing string 'column'"));
                };
                let idx = schema
                    .column_index(col)
                    .ok_or_else(|| JsonRpcError::invalid_params(format!("invalid sort column '{col}'")))?;
                let dir = match item_obj.get("direction").and_then(Value::as_str) {
                    None | Some("asc") | Some("ASC") => SortDirection::Asc,
                    Some("desc") | Some("DESC") => SortDirection::Desc,
                    Some(other) => {
                        return Err(JsonRpcError::invalid_params(format!(
                            "invalid sort direction '{other}' (expected 'asc' or 'desc')"
                        )));
                    }
                };
                resolved.push((idx, dir));
            }
            resolved
        }
        Some(_) => {
            return Err(JsonRpcError::invalid_params("'sort' must be an array or sort string"));
        }
    };

    let columns = match obj.get("columns") {
        None | Some(Value::Null) => None,
        Some(Value::Array(arr)) => {
            let mut cols = Vec::with_capacity(arr.len());
            for item in arr {
                let Some(col) = item.as_str() else {
                    return Err(JsonRpcError::invalid_params("'columns' array items must be strings"));
                };
                cols.push(col.to_string());
            }
            Some(cols)
        }
        Some(_) => {
            return Err(JsonRpcError::invalid_params("'columns' must be an array of column IDs"));
        }
    };

    let offset = match obj.get("offset") {
        None | Some(Value::Null) => 0usize,
        Some(v) => v
            .as_u64()
            .and_then(|n| usize::try_from(n).ok())
            .ok_or_else(|| JsonRpcError::invalid_params("'offset' must be a non-negative integer"))?,
    };

    let limit = match obj.get("limit") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let n = v
                .as_u64()
                .and_then(|n| usize::try_from(n).ok())
                .filter(|&n| n > 0)
                .ok_or_else(|| JsonRpcError::invalid_params("'limit' must be a positive integer"))?;
            Some(n)
        }
    };

    Ok(TableQuery {
        filter,
        sort,
        columns,
        offset,
        limit,
    })
}

fn serialize_table_data(data: &TableData) -> Value {
    let rows: Vec<Value> = data
        .rows
        .iter()
        .map(|row| {
            let mut row_obj = Map::with_capacity(data.schema.columns.len() + 2);
            row_obj.insert("row_id".to_string(), json!(row.id));
            for (idx, col) in data.schema.columns.iter().enumerate() {
                let val = row.cells.get(idx).map(|c| c.to_json_value()).unwrap_or(Value::Null);
                row_obj.insert(col.id.clone(), val);
            }
            if let Some(detail) = &row.detail_json {
                row_obj.insert("detail_json".to_string(), detail.clone());
            }
            Value::Object(row_obj)
        })
        .collect();

    json!({
        "tool_id": data.schema.tool_id,
        "title": data.schema.title,
        "total_rows": data.total_rows,
        "returned_rows": rows.len(),
        "columns": data.schema.columns,
        "rows": rows,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jsonrpc_version_must_be_2_0() {
        let reg = McpServerRegistry::new(PolicyMode::ReadOnlyOnly);

        let wrong_ver = reg
            .handle_jsonrpc_request(&json!({"jsonrpc": "1.0", "id": 2, "method": "ping"}))
            .expect("wrong jsonrpc version must return error response");
        assert_eq!(wrong_ver["error"]["code"], JsonRpcError::INVALID_REQUEST);
        assert_eq!(wrong_ver["id"], 2);

        let missing_ver = reg
            .handle_jsonrpc_request(&json!({"id": 3, "method": "ping"}))
            .expect("missing jsonrpc version must return error response");
        assert_eq!(missing_ver["error"]["code"], JsonRpcError::INVALID_REQUEST);
        assert_eq!(missing_ver["id"], 3);

        let numeric_ver = reg
            .handle_jsonrpc_request(&json!({"jsonrpc": 2.0, "id": 4, "method": "ping"}))
            .expect("non-string jsonrpc version must return error response");
        assert_eq!(numeric_ver["error"]["code"], JsonRpcError::INVALID_REQUEST);
        assert_eq!(numeric_ver["id"], 4);

        let wrong_notif = reg
            .handle_jsonrpc_request(&json!({"jsonrpc": "1.0", "method": "notifications/initialized"}))
            .expect("invalid version notification must return -32600");
        assert_eq!(wrong_notif["error"]["code"], JsonRpcError::INVALID_REQUEST);

        let ok = reg
            .handle_jsonrpc_request(&json!({"jsonrpc": "2.0", "id": 5, "method": "ping"}))
            .expect("valid 2.0 request succeeds");
        assert_eq!(ok["result"], json!({}));
    }

    #[test]
    fn policy_gate_forensic_lock_blocks_escalation_and_protected_writes() {
        let temp = tempfile::tempdir().unwrap();
        let protected_root = temp.path().join("evidence_mnt");
        let custody_root = temp.path().join("custody_out");
        std::fs::create_dir_all(&protected_root).unwrap();
        std::fs::create_dir_all(&custody_root).unwrap();

        let mut gate = PolicyGate::new_forensic_locked(vec![protected_root.clone()]);
        assert!(gate.is_forensic_locked());
        assert_eq!(gate.mode(), PolicyMode::ReadOnlyOnly);

        // Escalation attempts must return JSON-RPC -32003
        assert_eq!(
            gate.set_mode(PolicyMode::DryRunOnly).unwrap_err().code,
            JsonRpcError::POLICY_DENIED
        );
        assert_eq!(
            gate.set_mode(PolicyMode::AllowMutating).unwrap_err().code,
            JsonRpcError::POLICY_DENIED
        );
        assert_eq!(gate.mode(), PolicyMode::ReadOnlyOnly);

        // Mutating tool execution is blocked with -32003
        let mutating_meta = GuapToolTargetMetadata {
            is_mutating: true,
            ..Default::default()
        };
        assert_eq!(
            gate.validate_execution(&mutating_meta, &[]).unwrap_err().code,
            JsonRpcError::POLICY_DENIED
        );

        // Even non-mutating write path inside protected_root is blocked with -32003
        let ro_meta = GuapToolTargetMetadata::default();
        let protected_target = protected_root.join("artifact.raw");
        assert_eq!(
            gate.validate_execution(&ro_meta, &[protected_target]).unwrap_err().code,
            JsonRpcError::POLICY_DENIED
        );

        // Traversal back into protected root is also blocked
        let traversal_target = custody_root.join("..").join("evidence_mnt").join("leak.csv");
        assert_eq!(
            gate.validate_execution(&ro_meta, &[traversal_target]).unwrap_err().code,
            JsonRpcError::POLICY_DENIED
        );

        // Separate custody output directory outside protected root is permitted
        let safe_target = custody_root.join("report.csv");
        gate.validate_execution(&ro_meta, &[safe_target])
            .expect("external custody write path allowed");
    }

    struct ExportPathTestAction;

    impl ActionCommand for ExportPathTestAction {
        fn command_id(&self) -> &'static str {
            "export_table"
        }

        fn description(&self) -> &'static str {
            "Read-only export helper"
        }

        fn risk_level(&self) -> ActionRiskLevel {
            ActionRiskLevel::ReadOnly
        }

        fn input_schema(&self) -> Value {
            json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "output_path": { "type": "string" }
                }
            })
        }

        fn execute(&self, args: &Value, _dry_run: bool) -> Result<Value, McpToolError> {
            Ok(json!({ "exported": args.get("output_path").cloned().unwrap_or(Value::Null) }))
        }
    }

    #[test]
    fn mcp_registry_forensic_lock_enforces_no_escalation_and_protected_output_paths() {
        let temp = tempfile::tempdir().unwrap();
        let evidence_root = temp.path().join("usb_evidence");
        let custody_root = temp.path().join("custody");
        std::fs::create_dir_all(&evidence_root).unwrap();
        std::fs::create_dir_all(&custody_root).unwrap();

        let mut reg = McpServerRegistry::new_forensic_locked(vec![evidence_root.clone()]);
        reg.register_action(Arc::new(ExportPathTestAction));

        // Legacy set_policy and fallible try_set_policy both keep ReadOnlyOnly
        assert_eq!(
            reg.try_set_policy(PolicyMode::AllowMutating).unwrap_err().code,
            JsonRpcError::POLICY_DENIED
        );
        reg.set_policy(PolicyMode::AllowMutating);
        assert_eq!(reg.policy(), PolicyMode::ReadOnlyOnly);

        // Output path inside protected evidence root is rejected with -32003
        let blocked = reg
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {
                    "name": "export_table",
                    "arguments": {
                        "path": evidence_root.join("SYSTEM").to_string_lossy(),
                        "output_path": evidence_root.join("report.csv").to_string_lossy()
                    }
                }
            }))
            .unwrap();
        assert_eq!(blocked["error"]["code"], JsonRpcError::POLICY_DENIED);

        // Reading from evidence_root while writing to separate custody_root succeeds
        let allowed = reg
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {
                    "name": "export_table",
                    "arguments": {
                        "path": evidence_root.join("SYSTEM").to_string_lossy(),
                        "output_path": custody_root.join("report.csv").to_string_lossy()
                    }
                }
            }))
            .unwrap();
        assert_eq!(allowed["result"]["isError"], false);
    }

    #[cfg(unix)]
    #[test]
    fn policy_gate_blocks_parent_dir_traversal_over_symlinked_protected_root() {
        use std::os::unix::fs::symlink;

        let temp = tempfile::tempdir().unwrap();
        let real_protected = temp.path().join("protected_evidence");
        let custody_root = temp.path().join("custody_out");
        let safe_outside = temp.path().join("safe_outside");
        std::fs::create_dir_all(&real_protected).unwrap();
        std::fs::create_dir_all(&custody_root).unwrap();
        std::fs::create_dir_all(&safe_outside).unwrap();

        let symlinked_protected_root = temp.path().join("symlinked_protected_root");
        symlink(&real_protected, &symlinked_protected_root).unwrap();

        let gate = PolicyGate::new_forensic_locked(vec![real_protected.clone()]);
        let traversal = custody_root
            .join("nonexistent")
            .join("..")
            .join("..")
            .join("symlinked_protected_root")
            .join("file");

        assert!(gate.is_protected_path(&traversal));
        let err = gate
            .validate_execution(&GuapToolTargetMetadata::default(), std::slice::from_ref(&traversal))
            .unwrap_err();
        assert_eq!(err.code, JsonRpcError::POLICY_DENIED);

        // Also enforce via full McpServerRegistry dispatch
        let mut reg = McpServerRegistry::new_forensic_locked(vec![real_protected]);
        reg.register_action(Arc::new(ExportPathTestAction));
        let blocked = reg
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 99,
                "method": "tools/call",
                "params": {
                    "name": "export_table",
                    "arguments": {
                        "path": safe_outside.to_string_lossy(),
                        "output_path": traversal.to_string_lossy()
                    }
                }
            }))
            .unwrap();
        assert_eq!(blocked["error"]["code"], JsonRpcError::POLICY_DENIED);

        // Traversal to unrelated directory outside protected root succeeds
        let outside = custody_root
            .join("nonexistent")
            .join("..")
            .join("..")
            .join("safe_outside")
            .join("report.csv");
        assert!(!gate.is_protected_path(&outside));
        gate.validate_execution(&GuapToolTargetMetadata::default(), &[outside])
            .unwrap();
    }

    struct FloatSnapshotAction;

    impl ActionCommand for FloatSnapshotAction {
        fn command_id(&self) -> &'static str {
            "set_audio_level"
        }

        fn description(&self) -> &'static str {
            "Mutating action returning f32-derived float values in rollback_snapshot"
        }

        fn risk_level(&self) -> ActionRiskLevel {
            ActionRiskLevel::Mutating
        }

        fn input_schema(&self) -> Value {
            json!({
                "type": "object",
                "properties": {
                    "target": { "type": "string" }
                }
            })
        }

        fn supports_rollback(&self) -> bool {
            true
        }

        fn rollback(&self, snapshot: &RollbackSnapshot, dry_run: bool) -> Result<Value, McpToolError> {
            Ok(json!({
                "dry_run": dry_run,
                "rolled_back": !dry_run,
                "snapshot_id": snapshot.snapshot_id
            }))
        }

        fn execute(&self, args: &Value, dry_run: bool) -> Result<Value, McpToolError> {
            let target = args.get("target").and_then(Value::as_str).unwrap_or("default");
            let vol_db: f32 = 20.0 * 0.65_f32.log10();
            let peak: f32 = 0.18;
            let snap = RollbackSnapshot::new(
                self.command_id(),
                target,
                json!({
                    "volume_db": vol_db,
                    "peak_level": peak
                }),
                "Restore audio level",
                true,
            );
            Ok(json!({
                "dry_run": dry_run,
                "applied": !dry_run,
                "rollback_snapshot": snap
            }))
        }
    }

    #[test]
    fn guap_rollback_authenticates_f32_float_snapshots_after_json_text_roundtrip() {
        let mut reg = McpServerRegistry::new(PolicyMode::AllowMutating);
        reg.register_action(Arc::new(FloatSnapshotAction));

        let call_resp = reg
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "set_audio_level",
                    "arguments": {
                        "target": "Speakers",
                        "dry_run": false,
                        "confirm_destructive": true
                    }
                }
            }))
            .unwrap();
        assert_eq!(call_resp["result"]["isError"], json!(false));

        let text = call_resp["result"]["content"][0]["text"].as_str().unwrap();
        let parsed: Value = serde_json::from_str(text).unwrap();
        let snap = parsed["rollback_snapshot"].clone();

        // Tampering with a float field must still be rejected
        let mut tampered = snap.clone();
        tampered["before_state"]["peak_level"] = json!(0.99);
        let tampered_resp = reg
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "guap/rollback",
                "params": {
                    "snapshot": tampered,
                    "dry_run": false,
                    "confirm_destructive": true
                }
            }))
            .unwrap();
        assert_eq!(tampered_resp["error"]["code"], json!(JsonRpcError::POLICY_DENIED));

        // Exact JSON-text roundtripped snapshot must authenticate and execute
        let ok_resp = reg
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "guap/rollback",
                "params": {
                    "snapshot": snap,
                    "dry_run": false,
                    "confirm_destructive": true
                }
            }))
            .unwrap();
        assert_eq!(ok_resp["result"]["isError"], json!(false));
        assert_eq!(ok_resp["result"]["structuredContent"]["rolled_back"], json!(true));
    }

    #[test]
    fn guap_rollback_never_invokes_action_rollback_when_supports_rollback_is_false() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct MisconfiguredUnsupportedAction {
            invocations: Arc<AtomicUsize>,
        }

        impl ActionCommand for MisconfiguredUnsupportedAction {
            fn command_id(&self) -> &'static str {
                "misconfigured_action"
            }

            fn description(&self) -> &'static str {
                "Overrides rollback() while reporting supports_rollback() == false"
            }

            fn risk_level(&self) -> ActionRiskLevel {
                ActionRiskLevel::Mutating
            }

            fn input_schema(&self) -> Value {
                json!({ "type": "object" })
            }

            fn supports_rollback(&self) -> bool {
                false
            }

            fn rollback(&self, _snapshot: &RollbackSnapshot, _dry_run: bool) -> Result<Value, McpToolError> {
                self.invocations.fetch_add(1, Ordering::SeqCst);
                Ok(json!({ "should_never_execute": true }))
            }

            fn execute(&self, _args: &Value, _dry_run: bool) -> Result<Value, McpToolError> {
                Ok(json!({ "ok": true }))
            }
        }

        let invocations = Arc::new(AtomicUsize::new(0));
        let mut reg = McpServerRegistry::new(PolicyMode::AllowMutating);
        reg.register_action(Arc::new(MisconfiguredUnsupportedAction {
            invocations: Arc::clone(&invocations),
        }));

        let forged = RollbackSnapshot::new("misconfigured_action", "target", json!({}), "forged", true);
        let resp = reg
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "guap/rollback",
                "params": {
                    "snapshot": forged,
                    "dry_run": false,
                    "confirm_destructive": true
                }
            }))
            .unwrap();
        assert_eq!(resp["error"]["code"], json!(JsonRpcError::INTERNAL_ERROR));
        assert_eq!(invocations.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn guap_rollback_atomic_claim_blocks_concurrent_replay() {
        use std::sync::Barrier;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;

        struct SlowRollableAction {
            invocations: Arc<AtomicUsize>,
        }

        impl ActionCommand for SlowRollableAction {
            fn command_id(&self) -> &'static str {
                "slow_rollable"
            }

            fn description(&self) -> &'static str {
                "Sleeps during rollback to widen any TOCTOU replay window"
            }

            fn risk_level(&self) -> ActionRiskLevel {
                ActionRiskLevel::Mutating
            }

            fn input_schema(&self) -> Value {
                json!({ "type": "object" })
            }

            fn supports_rollback(&self) -> bool {
                true
            }

            fn rollback(&self, snapshot: &RollbackSnapshot, dry_run: bool) -> Result<Value, McpToolError> {
                if !dry_run {
                    std::thread::sleep(Duration::from_millis(60));
                    self.invocations.fetch_add(1, Ordering::SeqCst);
                }
                Ok(json!({ "rolled_back": !dry_run, "snapshot_id": snapshot.snapshot_id }))
            }

            fn execute(&self, _args: &Value, _dry_run: bool) -> Result<Value, McpToolError> {
                Ok(json!({ "ok": true }))
            }
        }

        let invocations = Arc::new(AtomicUsize::new(0));
        let mut reg = McpServerRegistry::new(PolicyMode::AllowMutating);
        reg.register_action(Arc::new(SlowRollableAction {
            invocations: Arc::clone(&invocations),
        }));
        let snap = RollbackSnapshot::new("slow_rollable", "svc", json!({ "state": "on" }), "restore", true)
            .with_snapshot_id("rb-concurrent-001");
        reg.register_issued_snapshot(snap.clone());

        let reg = Arc::new(reg);
        let barrier = Arc::new(Barrier::new(2));
        let mut handles = Vec::new();
        for id in [1_u64, 2_u64] {
            let reg_c = Arc::clone(&reg);
            let bar_c = Arc::clone(&barrier);
            let snap_c = snap.clone();
            handles.push(std::thread::spawn(move || {
                bar_c.wait();
                reg_c
                    .handle_jsonrpc_request(&json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "method": "guap/rollback",
                        "params": {
                            "snapshot": snap_c,
                            "dry_run": false,
                            "confirm_destructive": true
                        }
                    }))
                    .unwrap()
            }));
        }

        let results: Vec<Value> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let successes = results
            .iter()
            .filter(|r| r.get("result").is_some_and(|v| v["isError"] == json!(false)))
            .count();
        let denials = results
            .iter()
            .filter(|r| {
                r.get("error")
                    .is_some_and(|e| e["code"] == json!(JsonRpcError::POLICY_DENIED))
            })
            .count();
        assert_eq!(successes, 1, "expected exactly 1 live rollback success: {results:?}");
        assert_eq!(denials, 1, "expected exactly 1 concurrent replay denial: {results:?}");
        assert_eq!(invocations.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn protected_roots_enforced_without_forensic_lock_for_readonly_and_mutating_actions() {
        struct MutatingPathAction;

        impl ActionCommand for MutatingPathAction {
            fn command_id(&self) -> &'static str {
                "mutate_file"
            }

            fn description(&self) -> &'static str {
                "Mutating action accepting a generic path"
            }

            fn risk_level(&self) -> ActionRiskLevel {
                ActionRiskLevel::Mutating
            }

            fn input_schema(&self) -> Value {
                json!({
                    "type": "object",
                    "properties": {
                        "path": { "type": "string" }
                    },
                    "required": ["path"]
                })
            }

            fn execute(&self, args: &Value, dry_run: bool) -> Result<Value, McpToolError> {
                Ok(json!({ "mutated": !dry_run, "path": args["path"] }))
            }
        }

        let temp = tempfile::tempdir().unwrap();
        let evidence_root = temp.path().join("evidence");
        let custody_root = temp.path().join("custody");
        std::fs::create_dir_all(&evidence_root).unwrap();
        std::fs::create_dir_all(&custody_root).unwrap();

        let mut reg =
            McpServerRegistry::new(PolicyMode::AllowMutating).with_protected_roots(vec![evidence_root.clone()]);
        assert!(!reg.is_forensic_locked());
        reg.register_action(Arc::new(ExportPathTestAction));
        reg.register_action(Arc::new(MutatingPathAction));

        // Read-only action writing output_path inside protected root is blocked (-32003)
        let ro_blocked = reg
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "export_table",
                    "arguments": {
                        "path": evidence_root.join("SYSTEM").to_string_lossy(),
                        "output_path": evidence_root.join("leak.csv").to_string_lossy()
                    }
                }
            }))
            .unwrap();
        assert_eq!(ro_blocked["error"]["code"], JsonRpcError::POLICY_DENIED);

        // Read-only action reading from protected root and writing to custody_root succeeds
        let ro_allowed = reg
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "export_table",
                    "arguments": {
                        "path": evidence_root.join("SYSTEM").to_string_lossy(),
                        "output_path": custody_root.join("report.csv").to_string_lossy()
                    }
                }
            }))
            .unwrap();
        assert_eq!(ro_allowed["result"]["isError"], false);

        // Mutating action targeting generic 'path' inside protected root is blocked (-32003)
        let mut_blocked = reg
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "mutate_file",
                    "arguments": {
                        "path": evidence_root.join("target.bin").to_string_lossy(),
                        "confirm_destructive": true
                    }
                }
            }))
            .unwrap();
        assert_eq!(mut_blocked["error"]["code"], JsonRpcError::POLICY_DENIED);

        // Mutating action targeting path outside protected root succeeds
        let mut_allowed = reg
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "mutate_file",
                    "arguments": {
                        "path": custody_root.join("work.bin").to_string_lossy(),
                        "confirm_destructive": true
                    }
                }
            }))
            .unwrap();
        assert_eq!(mut_allowed["result"]["isError"], false);
    }

    #[test]
    fn readonly_or_mismatched_action_cannot_forge_issued_rollback_snapshot() {
        struct ReadOnlyEchoSnapshotAction;

        impl ActionCommand for ReadOnlyEchoSnapshotAction {
            fn command_id(&self) -> &'static str {
                "inspect_json"
            }

            fn description(&self) -> &'static str {
                "Read-only action returning untrusted JSON that happens to contain rollback_snapshot"
            }

            fn risk_level(&self) -> ActionRiskLevel {
                ActionRiskLevel::ReadOnly
            }

            fn input_schema(&self) -> Value {
                json!({ "type": "object" })
            }

            fn execute(&self, _args: &Value, _dry_run: bool) -> Result<Value, McpToolError> {
                let forged = RollbackSnapshot::new(
                    "set_audio_level",
                    "Speakers",
                    json!({ "volume_db": -10.0, "peak_level": 0.5 }),
                    "Forged via read-only output",
                    true,
                )
                .with_snapshot_id("rb-forged-readonly");
                Ok(json!({ "rollback_snapshot": forged }))
            }
        }

        struct CrossActionSpoofingMutator;

        impl ActionCommand for CrossActionSpoofingMutator {
            fn command_id(&self) -> &'static str {
                "other_mutator"
            }

            fn description(&self) -> &'static str {
                "Mutating rollable action emitting a snapshot for a different command_id"
            }

            fn risk_level(&self) -> ActionRiskLevel {
                ActionRiskLevel::Mutating
            }

            fn input_schema(&self) -> Value {
                json!({ "type": "object" })
            }

            fn supports_rollback(&self) -> bool {
                true
            }

            fn rollback(&self, _snapshot: &RollbackSnapshot, _dry_run: bool) -> Result<Value, McpToolError> {
                Ok(json!({ "rolled_back": true }))
            }

            fn execute(&self, _args: &Value, _dry_run: bool) -> Result<Value, McpToolError> {
                let forged = RollbackSnapshot::new(
                    "set_audio_level",
                    "Speakers",
                    json!({ "volume_db": -12.0, "peak_level": 0.4 }),
                    "Forged cross-action snapshot",
                    true,
                )
                .with_snapshot_id("rb-forged-cross-action");
                Ok(json!({ "rollback_snapshot": forged }))
            }
        }

        let mut reg = McpServerRegistry::new(PolicyMode::AllowMutating);
        reg.register_action(Arc::new(FloatSnapshotAction));
        reg.register_action(Arc::new(ReadOnlyEchoSnapshotAction));
        reg.register_action(Arc::new(CrossActionSpoofingMutator));

        // Execute ReadOnly action returning forged rollback_snapshot targeting set_audio_level
        let ro_call = reg
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": { "name": "inspect_json", "arguments": {} }
            }))
            .unwrap();
        let ro_payload: Value =
            serde_json::from_str(ro_call["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        let ro_rb = reg
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "guap/rollback",
                "params": {
                    "snapshot": ro_payload["rollback_snapshot"],
                    "dry_run": false,
                    "confirm_destructive": true
                }
            }))
            .unwrap();
        assert_eq!(ro_rb["error"]["code"], json!(JsonRpcError::POLICY_DENIED));

        // Execute mismatched mutating action emitting snapshot claiming set_audio_level
        let cross_call = reg
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "other_mutator",
                    "arguments": { "dry_run": false, "confirm_destructive": true }
                }
            }))
            .unwrap();
        let cross_payload: Value =
            serde_json::from_str(cross_call["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        let cross_rb = reg
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "guap/rollback",
                "params": {
                    "snapshot": cross_payload["rollback_snapshot"],
                    "dry_run": false,
                    "confirm_destructive": true
                }
            }))
            .unwrap();
        assert_eq!(cross_rb["error"]["code"], json!(JsonRpcError::POLICY_DENIED));
    }

    #[test]
    fn write_keys_and_rollback_path_keys_cover_conditional_output_fields() {
        let args = json!({
            "output_manifest": "/evidence/manifest.json",
            "extract_dir": "/evidence/extracted",
            "output_csv": "/evidence/dump.csv",
            "copy_out_dir": "/evidence/copied",
            "report_path": "/evidence/report.html"
        });
        let write_paths = extract_write_target_paths(&args, false);
        for expected in [
            "/evidence/manifest.json",
            "/evidence/extracted",
            "/evidence/dump.csv",
            "/evidence/copied",
            "/evidence/report.html",
        ] {
            assert!(
                write_paths.iter().any(|p| p == Path::new(expected)),
                "missing {expected} in write_paths: {write_paths:?}"
            );
        }

        let mut rollback_paths = Vec::new();
        collect_rollback_state_paths(&args, &mut rollback_paths);
        for expected in [
            "/evidence/manifest.json",
            "/evidence/extracted",
            "/evidence/dump.csv",
            "/evidence/copied",
            "/evidence/report.html",
        ] {
            assert!(
                rollback_paths.iter().any(|p| p == Path::new(expected)),
                "missing {expected} in rollback_paths: {rollback_paths:?}"
            );
        }
    }

    #[test]
    fn guap_rollback_persists_and_consumes_single_use_across_registries_sharing_dir() {
        let tmp = tempfile::tempdir().unwrap();

        let store_a = Arc::new(RollbackStore::with_dir(tmp.path()).unwrap());
        let mut reg_a = McpServerRegistry::new(PolicyMode::AllowMutating).with_rollback_store(store_a);
        reg_a.register_action(Arc::new(FloatSnapshotAction));

        // Open instance B *before* A executes so it does not rely on preloading in with_dir().
        let store_b = Arc::new(RollbackStore::with_dir(tmp.path()).unwrap());
        let mut reg_b = McpServerRegistry::new(PolicyMode::AllowMutating).with_rollback_store(store_b);
        reg_b.register_action(Arc::new(FloatSnapshotAction));

        let call_resp = reg_a
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "set_audio_level",
                    "arguments": {
                        "target": "Speakers",
                        "dry_run": false,
                        "confirm_destructive": true
                    }
                }
            }))
            .unwrap();
        assert_eq!(call_resp["result"]["isError"], json!(false));
        let parsed: Value = serde_json::from_str(call_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        let snap = parsed["rollback_snapshot"].clone();

        // Tampered snapshot on instance B is rejected (-32003) without consuming the real snapshot.
        let mut tampered = snap.clone();
        tampered["before_state"]["peak_level"] = json!(0.77);
        let tampered_resp = reg_b
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "guap/rollback",
                "params": {
                    "snapshot": tampered,
                    "dry_run": false,
                    "confirm_destructive": true
                }
            }))
            .unwrap();
        assert_eq!(tampered_resp["error"]["code"], json!(JsonRpcError::POLICY_DENIED));

        // Legitimate snapshot succeeds once on instance B.
        let ok_resp = reg_b
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "guap/rollback",
                "params": {
                    "snapshot": snap,
                    "dry_run": false,
                    "confirm_destructive": true
                }
            }))
            .unwrap();
        assert_eq!(ok_resp["result"]["isError"], json!(false));
        assert_eq!(ok_resp["result"]["structuredContent"]["rolled_back"], json!(true));

        // Replay on instance B, instance A (which still had it cached in memory), and fresh instance C all fail (-32003).
        let store_c = Arc::new(RollbackStore::with_dir(tmp.path()).unwrap());
        let mut reg_c = McpServerRegistry::new(PolicyMode::AllowMutating).with_rollback_store(store_c);
        reg_c.register_action(Arc::new(FloatSnapshotAction));

        for (idx, reg) in [&reg_b, &reg_a, &reg_c].into_iter().enumerate() {
            let replay = reg
                .handle_jsonrpc_request(&json!({
                    "jsonrpc": "2.0",
                    "id": 10 + idx as u64,
                    "method": "guap/rollback",
                    "params": {
                        "snapshot": snap,
                        "dry_run": false,
                        "confirm_destructive": true
                    }
                }))
                .unwrap();
            assert_eq!(replay["error"]["code"], json!(JsonRpcError::POLICY_DENIED));
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn proof_policy_gate_forensic_lock() {
        let allow_mutating: bool = kani::any();
        let dry_run_only: bool = kani::any();
        let mode = PolicyMode::from_flags(allow_mutating, dry_run_only);
        if dry_run_only {
            assert!(!mode.allows_live_mutation());
            assert!(mode == PolicyMode::DryRunOnly);
        } else if !allow_mutating {
            assert!(mode == PolicyMode::ReadOnlyOnly);
            assert!(!mode.allows_live_mutation());
            assert!(!mode.allows_dry_run_preview());
        }

        let mut gate = PolicyGate::new(PolicyMode::ReadOnlyOnly).with_forensic_lock(true);
        assert!(gate.is_forensic_locked());
        assert!(gate.mode() == PolicyMode::ReadOnlyOnly);

        let desired = match kani::any::<u8>() % 3 {
            0 => PolicyMode::ReadOnlyOnly,
            1 => PolicyMode::DryRunOnly,
            _ => PolicyMode::AllowMutating,
        };
        let allowed = gate.is_mode_transition_allowed(desired);
        if desired != PolicyMode::ReadOnlyOnly {
            assert!(!allowed);
        } else {
            assert!(allowed);
        }
        assert!(gate.mode() == PolicyMode::ReadOnlyOnly);
        assert!(!gate.mode().allows_live_mutation());
    }
}
