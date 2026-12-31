use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use guap_export::{CustodyManifest, ExportFormat, ExportOptions, write_table_export};
use guap_mcp::{ActionCommand, ActionRiskLevel};
use guap_table::{
    ColumnDef, FilterExpr, Row, SortDirection, TableData, TableProvider, TableQuery, TableSchema, TargetEnvironment,
};
use serde_json::{Map, Value};

/// Schema-bound arguments extracted from the active [`Win32GridState`] selection for an [`ActionCommand`].
#[derive(Debug, Clone, PartialEq)]
pub struct BoundActionArgs {
    /// Arguments matching the action's `input_schema` (never includes `confirm_destructive` or `dry_run`).
    pub args: Map<String, Value>,
    /// Required schema properties that could not be satisfied from the selected row or schema defaults.
    pub missing_required: Vec<String>,
    /// Whether at least one property was populated from the currently selected row.
    pub bound_from_row: bool,
}

#[derive(Debug, Clone)]
pub struct Win32TableHostConfig {
    pub app_title: String,
    pub dark_mode: bool,
    pub show_hex_pane: bool,
    pub default_export_dir: Option<PathBuf>,
}

impl Default for Win32TableHostConfig {
    fn default() -> Self {
        Self {
            app_title: "GUAP Console".to_string(),
            dark_mode: true,
            show_hex_pane: true,
            default_export_dir: None,
        }
    }
}

pub struct Win32GridState {
    pub app_title: String,
    pub providers: Vec<Arc<dyn TableProvider>>,
    pub actions: Vec<Arc<dyn ActionCommand>>,
    pub active_tool_idx: usize,
    pub schema: Option<TableSchema>,
    pub data: TableData,
    pub filter_text: String,
    pub use_regex: bool,
    pub sort_col: Option<usize>,
    pub sort_dir: SortDirection,
    pub selected_row: Option<usize>,
    pub show_hex_pane: bool,
    pub dark_mode: bool,
    pub default_export_dir: Option<PathBuf>,
    pub target_environment: TargetEnvironment,
    pub status_message: String,
    pub last_error: Option<String>,
}

impl Win32GridState {
    pub fn new(
        config: Win32TableHostConfig,
        providers: Vec<Arc<dyn TableProvider>>,
        actions: Vec<Arc<dyn ActionCommand>>,
    ) -> Self {
        let mut state = Self {
            app_title: config.app_title,
            providers,
            actions,
            active_tool_idx: 0,
            schema: None,
            data: TableData {
                schema: TableSchema::new("empty", "No Tools Registered", Vec::new()),
                rows: Vec::new(),
                total_rows: 0,
            },
            filter_text: String::new(),
            use_regex: false,
            sort_col: None,
            sort_dir: SortDirection::Asc,
            selected_row: None,
            show_hex_pane: config.show_hex_pane,
            dark_mode: config.dark_mode,
            default_export_dir: config.default_export_dir,
            target_environment: TargetEnvironment::LiveHost,
            status_message: "Ready".to_string(),
            last_error: None,
        };
        if !state.providers.is_empty() {
            state.sync_default_sort();
            state.refresh();
        }
        state
    }

    pub fn active_provider(&self) -> Option<&Arc<dyn TableProvider>> {
        self.providers.get(self.active_tool_idx)
    }

    pub fn active_tool_id(&self) -> Option<&str> {
        self.active_provider().map(|p| p.tool_id())
    }

    pub fn select_tool(&mut self, idx: usize) -> bool {
        if idx >= self.providers.len() {
            return false;
        }
        self.active_tool_idx = idx;
        self.selected_row = None;
        self.sync_default_sort();
        if let Some(provider) = self.active_provider() {
            self.data = TableData {
                schema: provider.schema(),
                rows: Vec::new(),
                total_rows: 0,
            };
        }
        self.refresh();
        true
    }

    pub fn select_tool_by_id(&mut self, tool_id: &str) -> bool {
        if let Some(idx) = self.providers.iter().position(|p| p.tool_id() == tool_id) {
            self.select_tool(idx)
        } else {
            false
        }
    }

    pub fn set_filter(&mut self, text: String) {
        self.filter_text = text;
        self.selected_row = None;
        self.refresh();
    }

    pub fn set_use_regex(&mut self, use_regex: bool) {
        self.use_regex = use_regex;
        self.selected_row = None;
        self.refresh();
    }

    pub fn toggle_sort(&mut self, col_idx: usize) -> bool {
        let sortable = self.data.schema.columns.get(col_idx).is_some_and(|c| c.sortable);
        if !sortable {
            return false;
        }
        if self.sort_col == Some(col_idx) {
            self.sort_dir = match self.sort_dir {
                SortDirection::Asc => SortDirection::Desc,
                SortDirection::Desc => SortDirection::Asc,
            };
        } else {
            self.sort_col = Some(col_idx);
            self.sort_dir = SortDirection::Asc;
        }
        self.selected_row = None;
        self.refresh();
        true
    }

    fn sync_default_sort(&mut self) {
        if let Some(provider) = self.active_provider() {
            let schema = provider.schema();
            if let Some((col, dir)) = schema.default_sort {
                self.sort_col = Some(col);
                self.sort_dir = dir;
            } else {
                self.sort_col = None;
                self.sort_dir = SortDirection::Asc;
            }
            self.schema = Some(schema);
        }
    }

    pub fn refresh(&mut self) {
        let Some(provider) = self.active_provider().cloned() else {
            return;
        };

        let filter = if self.filter_text.trim().is_empty() {
            None
        } else if self.use_regex {
            if let Err(err) = regex::Regex::new(&self.filter_text) {
                let msg = format!("Invalid regex: {err}");
                self.last_error = Some(msg.clone());
                self.status_message = msg;
                return;
            }
            Some(FilterExpr::Regex {
                column: None,
                pattern: self.filter_text.clone(),
            })
        } else {
            Some(FilterExpr::Contains {
                column: None,
                pattern: self.filter_text.clone(),
                case_sensitive: false,
            })
        };

        let sort = self.sort_col.map(|col| vec![(col, self.sort_dir)]).unwrap_or_default();

        // Virtual SysListView32 (LVS_OWNERDATA) handles unlimited rows without a 10k cap.
        let query = TableQuery {
            filter,
            sort,
            columns: None,
            offset: 0,
            limit: None,
        };

        match provider.query(&query) {
            Ok(data) => {
                self.last_error = None;
                self.status_message = format!("{}: {} rows", data.schema.title, data.rows.len());
                self.schema = Some(data.schema.clone());
                self.data = data;
                if self.selected_row.is_some_and(|idx| idx >= self.data.rows.len()) {
                    self.selected_row = None;
                }
            }
            Err(err) => {
                let msg = format!("Query error: {err}");
                self.last_error = Some(msg.clone());
                self.status_message = msg;
            }
        }
    }

    pub fn row_count(&self) -> usize {
        self.data.rows.len()
    }

    pub fn columns(&self) -> &[ColumnDef] {
        &self.data.schema.columns
    }

    pub fn selected_row_ref(&self) -> Option<&Row> {
        self.selected_row.and_then(|idx| self.data.rows.get(idx))
    }

    pub fn cell_text(&self, row_idx: usize, col_idx: usize) -> String {
        let Some(row) = self.data.rows.get(row_idx) else {
            return String::new();
        };
        let Some(cell) = row.cells.get(col_idx) else {
            return String::new();
        };
        let col_type = self
            .data
            .schema
            .columns
            .get(col_idx)
            .map_or(guap_table::ColumnType::Text, |c| c.col_type);
        cell.format_human(col_type)
    }

    pub fn format_inspector_crlf(&self) -> String {
        let Some(row) = self.selected_row_ref() else {
            return "Select a row to inspect details and raw bytes.".to_string();
        };

        let mut lf = String::new();
        let _ = writeln!(lf, "Row ID: {}", row.id);
        for (idx, col) in self.data.schema.columns.iter().enumerate() {
            let val = row
                .cells
                .get(idx)
                .map(|c| c.format_human(col.col_type))
                .unwrap_or_default();
            let _ = writeln!(lf, "{}: {}", col.label, val);
        }

        if let Some(detail) = &row.detail_json {
            let _ = writeln!(lf, "\n--- Detail JSON ---");
            let pretty = serde_json::to_string_pretty(detail).unwrap_or_else(|_| detail.to_string());
            lf.push_str(&pretty);
            lf.push('\n');
        }

        if self.show_hex_pane
            && let Some(bytes) = &row.raw_bytes
        {
            let _ = writeln!(lf, "\n--- Raw Bytes ({} bytes) ---", bytes.len());
            lf.push_str(&format_hex_dump(bytes, 4096));
        }

        lf.replace('\n', "\r\n")
    }

    pub fn with_target_environment(mut self, target: TargetEnvironment) -> Self {
        self.target_environment = target;
        self
    }

    pub fn set_target_environment(&mut self, target: TargetEnvironment) {
        self.target_environment = target;
    }

    pub fn validate_export_path(&self, path: &Path) -> Result<(), String> {
        validate_export_target(&self.target_environment, path)
    }

    pub fn export_to_path(&self, path: &Path, fmt: ExportFormat) -> anyhow::Result<CustodyManifest> {
        self.validate_export_path(path).map_err(anyhow::Error::msg)?;
        let manifest = write_table_export(&self.data, path, fmt, &ExportOptions::default())?;
        Ok(manifest)
    }

    /// Binds schema-matching parameters for `action` from the currently selected grid row
    /// (and its `detail_json` object, if present), reporting any missing required fields.
    ///
    /// Control flags (`confirm_destructive`, `dry_run`) are never copied from row data so the
    /// Win32 host always governs preview-first confirmation explicitly.
    pub fn bind_action_args(&self, action: &dyn ActionCommand) -> BoundActionArgs {
        let schema = action.input_schema();
        let properties = schema.get("properties").and_then(Value::as_object);
        let required: Vec<String> = schema
            .get("required")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .filter(|k| !matches!(*k, "confirm_destructive" | "dry_run"))
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();

        let mut row_fields: BTreeMap<String, Value> = BTreeMap::new();
        if let Some(row) = self.selected_row_ref() {
            if let Some(detail_obj) = row.detail_json.as_ref().and_then(Value::as_object) {
                for (k, v) in detail_obj {
                    if !v.is_null() {
                        row_fields.insert(k.clone(), v.clone());
                    }
                }
            }
            for (idx, col) in self.data.schema.columns.iter().enumerate() {
                if let Some(cell) = row.cells.get(idx)
                    && !cell.is_null()
                {
                    row_fields.insert(col.id.clone(), cell.to_json_value());
                }
            }
        }

        let active_tool = self.active_tool_id().unwrap_or_default();
        let mut args = Map::new();
        let mut bound_from_row = false;

        if let Some(props) = properties {
            for (prop_name, prop_schema) in props {
                if matches!(prop_name.as_str(), "confirm_destructive" | "dry_run") {
                    continue;
                }
                if let Some(val) = lookup_row_value_for_prop(&row_fields, prop_name, prop_schema, active_tool) {
                    args.insert(prop_name.clone(), val);
                    bound_from_row = true;
                } else if required.iter().any(|r| r == prop_name)
                    && let Some(default_val) = prop_schema.get("default")
                    && !default_val.is_null()
                    && value_matches_prop_schema(default_val, prop_schema)
                {
                    args.insert(prop_name.clone(), default_val.clone());
                }
            }
        }

        let mut missing_required = Vec::new();
        for req_name in &required {
            if !args.contains_key(req_name) {
                let fallback_schema = properties.and_then(|p| p.get(req_name)).unwrap_or(&Value::Null);
                if let Some(val) = lookup_row_value_for_prop(&row_fields, req_name, fallback_schema, active_tool) {
                    args.insert(req_name.clone(), val);
                    bound_from_row = true;
                } else {
                    missing_required.push(req_name.clone());
                }
            }
        }

        BoundActionArgs {
            args,
            missing_required,
            bound_from_row,
        }
    }
}

fn candidate_row_keys(prop_name: &str, active_tool: &str) -> Vec<&'static str> {
    let mut aliases = Vec::new();
    match prop_name {
        "tool" => {
            aliases.push("qualified_id");
            aliases.push("tool_id");
        }
        "runbook_id" => {
            if active_tool.contains("runbook") {
                aliases.push("id");
            }
        }
        "card_id" => {
            if active_tool.contains("approval") || active_tool.contains("card") {
                aliases.push("id");
            }
        }
        "profile_id" => {
            if active_tool.contains("job") || active_tool.contains("profile") {
                aliases.push("id");
            }
        }
        "path" => {
            aliases.push("file_path");
            aliases.push("full_path");
        }
        _ => {}
    }
    aliases
}

fn find_field_ci<'a>(row_fields: &'a BTreeMap<String, Value>, key: &str) -> Option<&'a Value> {
    if let Some(v) = row_fields.get(key) {
        return Some(v);
    }
    row_fields
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v)
}

fn coerce_value_for_prop_schema(raw: &Value, prop_schema: &Value) -> Option<Value> {
    if raw.is_null() {
        return None;
    }
    let coerced = match prop_schema.get("type").and_then(Value::as_str) {
        Some("string") => match raw {
            Value::String(s) if !s.trim().is_empty() => Value::String(s.clone()),
            _ => return None,
        },
        Some("integer") => match raw {
            Value::Number(n) if n.is_i64() || n.is_u64() => raw.clone(),
            Value::String(s) => {
                if let Ok(u) = s.trim().parse::<u64>() {
                    Value::Number(u.into())
                } else if let Ok(i) = s.trim().parse::<i64>() {
                    Value::Number(i.into())
                } else {
                    return None;
                }
            }
            _ => return None,
        },
        Some("number") => match raw {
            Value::Number(_) => raw.clone(),
            _ => return None,
        },
        Some("boolean") => match raw {
            Value::Bool(_) => raw.clone(),
            _ => return None,
        },
        Some("array") => match raw {
            Value::Array(_) => raw.clone(),
            _ => return None,
        },
        Some("object") => match raw {
            Value::Object(_) => raw.clone(),
            _ => return None,
        },
        _ => raw.clone(),
    };

    if value_matches_prop_schema(&coerced, prop_schema) {
        Some(coerced)
    } else {
        None
    }
}

fn value_matches_prop_schema(val: &Value, prop_schema: &Value) -> bool {
    if let Some(enum_vals) = prop_schema.get("enum").and_then(Value::as_array)
        && !enum_vals.iter().any(|allowed| allowed == val)
    {
        return false;
    }
    if let Some(min) = prop_schema.get("minimum").and_then(Value::as_i64)
        && let Some(actual) = val.as_i64()
        && actual < min
    {
        return false;
    }
    true
}

fn lookup_row_value_for_prop(
    row_fields: &BTreeMap<String, Value>,
    prop_name: &str,
    prop_schema: &Value,
    active_tool: &str,
) -> Option<Value> {
    if let Some(raw) = find_field_ci(row_fields, prop_name)
        && let Some(val) = coerce_value_for_prop_schema(raw, prop_schema)
    {
        return Some(val);
    }
    for alias in candidate_row_keys(prop_name, active_tool) {
        if let Some(raw) = find_field_ci(row_fields, alias)
            && let Some(val) = coerce_value_for_prop_schema(raw, prop_schema)
        {
            return Some(val);
        }
    }
    None
}

pub const USB_FORENSICS_EXPORT_REFUSAL: &str = "-32003 SAFETY REFUSAL: Cannot export inside protected evidence_root";

/// Refuses export paths that resolve inside `TargetEnvironment::UsbForensics { evidence_root, .. }`.
pub fn validate_export_target(target: &TargetEnvironment, path: &Path) -> Result<(), String> {
    if let TargetEnvironment::UsbForensics { evidence_root, .. } = target
        && !evidence_root.is_empty()
        && guap_export::is_inside_root(path, Path::new(evidence_root))
    {
        return Err(USB_FORENSICS_EXPORT_REFUSAL.to_string());
    }
    Ok(())
}

/// Truncates a string to at most `max_chars` Unicode scalar values for Win32 MessageBox display.
pub fn truncate_dialog_text(raw: &str, max_chars: usize) -> String {
    let mut chars = raw.chars();
    let prefix: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{prefix}\n... (truncated)")
    } else {
        prefix
    }
}

/// Formats an operator-friendly guidance message when an Actions menu command is missing
/// one or more required schema parameters from the currently selected grid row.
pub fn format_missing_action_params_message(
    action: &dyn ActionCommand,
    missing_required: &[String],
    has_selected_row: bool,
    active_tool: Option<&str>,
) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Action '{}' requires additional parameters:", action.command_id());
    let _ = writeln!(out, "  Missing: {}", missing_required.join(", "));
    let _ = writeln!(out);
    if !has_selected_row {
        let _ = writeln!(
            out,
            "Select a row in the matching table first so its fields can be bound automatically, or invoke this action via CLI / MCP."
        );
    } else {
        let tool_hint = active_tool.unwrap_or("active table");
        let _ = writeln!(
            out,
            "The selected row in '{tool_hint}' does not supply all required fields for this action. Switch to the matching table and select a target row, or invoke this action via CLI / MCP."
        );
    }
    out.trim_end().to_string()
}

/// Formats the confirmation prompt shown after a mutating action's `dry_run = true` preview succeeds.
pub fn format_mutating_action_confirm_prompt(action: &dyn ActionCommand, preview: &Value) -> String {
    let risk_label = match action.risk_level() {
        ActionRiskLevel::ReadOnly => "ReadOnly",
        ActionRiskLevel::Mutating => "Mutating",
        ActionRiskLevel::PrivilegedMutating => "PrivilegedMutating",
    };
    let preview_pretty = serde_json::to_string_pretty(preview).unwrap_or_else(|_| preview.to_string());
    let preview_bounded = truncate_dialog_text(&preview_pretty, 1800);
    format!(
        "Confirm live execution of '{}'?\nRisk Level: {risk_label}\n{}\n\n--- Dry-Run Preview ---\n{preview_bounded}\n\nProceed with live execution?",
        action.command_id(),
        action.description()
    )
}

/// Writes `s` as UTF-16 into `buf`, never splitting a surrogate pair and always
/// writing a trailing NUL (`0`) terminator even when `s` is empty.
pub fn write_utf16_into_buf(s: &str, buf: &mut [u16]) {
    if buf.is_empty() {
        return;
    }
    let max_units = buf.len() - 1;
    let mut written = 0usize;
    let mut tmp = [0u16; 2];

    for ch in s.chars() {
        let encoded = ch.encode_utf16(&mut tmp);
        if written + encoded.len() > max_units {
            break;
        }
        buf[written..written + encoded.len()].copy_from_slice(encoded);
        written += encoded.len();
    }
    buf[written] = 0;
}

pub fn format_hex_dump(bytes: &[u8], max_bytes: usize) -> String {
    let slice = &bytes[..bytes.len().min(max_bytes)];
    let mut out = String::new();
    for (chunk_idx, chunk) in slice.chunks(16).enumerate() {
        let offset = chunk_idx * 16;
        let _ = write!(out, "{offset:08x}  ");
        for i in 0..16 {
            if i < chunk.len() {
                let _ = write!(out, "{:02x} ", chunk[i]);
            } else {
                out.push_str("   ");
            }
            if i == 7 {
                out.push(' ');
            }
        }
        out.push_str(" |");
        for &b in chunk {
            let ch = if (0x20..=0x7e).contains(&b) { b as char } else { '.' };
            out.push(ch);
        }
        out.push_str("|\n");
    }
    if bytes.len() > max_bytes {
        let _ = writeln!(out, "... ({} more bytes truncated)", bytes.len() - max_bytes);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use guap_table::{CellValue, ColumnType, InMemoryTableProvider};

    fn make_provider(id: &'static str, title: &'static str, count: usize) -> Arc<dyn TableProvider> {
        let schema = TableSchema::new(
            id,
            title,
            vec![
                ColumnDef::new("id", "ID", ColumnType::Uint),
                ColumnDef::new("name", "Name", ColumnType::Text),
                ColumnDef::new("size", "Size", ColumnType::BytesSize),
                ColumnDef::new("notes", "Notes", ColumnType::Text).with_sortable(false),
            ],
        );
        let rows = (0..count)
            .map(|i| {
                Row::new(
                    i as u64,
                    vec![
                        CellValue::Uint(i as u64),
                        CellValue::Text(format!("{id}-row-{i:05}")),
                        CellValue::Bytes((i as u64) * 1024),
                        CellValue::Text("meta".into()),
                    ],
                )
                .with_detail_json(serde_json::json!({ "idx": i }))
                .with_raw_bytes(vec![
                    0x4d,
                    0x5a,
                    0x90,
                    0x00,
                    u8::try_from(i & 0xff).expect("masked byte fits u8"),
                ])
            })
            .collect();

        Arc::new(InMemoryTableProvider::new(id, title, schema, rows))
    }

    #[test]
    fn win32_state_25k_no_cap_filter_sort_and_export() {
        let p1 = make_provider("alpha", "Alpha 25k", 25_000);
        let p2 = make_provider("beta", "Beta 25", 25);

        let mut state = Win32GridState::new(Win32TableHostConfig::default(), vec![p1, p2], Vec::new());

        // No 10k row cap!
        assert_eq!(state.row_count(), 25_000);
        assert_eq!(state.cell_text(24_999, 0), "24999");
        assert_eq!(state.cell_text(24_999, 1), "alpha-row-24999");

        // Toggle sort Asc -> Desc
        assert!(state.toggle_sort(0));
        assert_eq!(state.cell_text(0, 0), "0");
        assert!(state.toggle_sort(0));
        assert_eq!(state.cell_text(0, 0), "24999");

        // Non-sortable column guard
        assert!(!state.toggle_sort(3));

        // Substring filter
        state.set_filter("row-2499".into());
        assert_eq!(state.row_count(), 10);

        // Regex filter + invalid regex graceful error
        state.set_use_regex(true);
        state.set_filter("^alpha-row-2499[0-4]$".into());
        assert_eq!(state.row_count(), 5);
        assert!(state.last_error.is_none());

        state.set_filter("[invalid".into());
        assert!(state.last_error.is_some());

        // Inspector CRLF formatting with detail_json and raw_bytes hex dump
        state.selected_row = Some(0);
        let crlf = state.format_inspector_crlf();
        assert!(crlf.contains("\r\n"));
        assert!(crlf.contains("Detail JSON"));
        assert!(crlf.contains("4d 5a 90 00"));

        // Export to tempfile
        let tmp = tempfile::tempdir().unwrap();
        let out_csv = tmp.path().join("alpha.csv");
        let manifest = state.export_to_path(&out_csv, ExportFormat::Csv).unwrap();
        assert_eq!(manifest.artifact_count, 1);
        assert!(out_csv.exists());

        // Switch tool with invalid regex clears stale rows from previous tool; clearing filter loads all 25 rows
        assert!(state.select_tool_by_id("beta"));
        assert_eq!(state.row_count(), 0);
        assert_eq!(state.selected_row, None);

        state.set_use_regex(false);
        state.set_filter(String::new());
        assert_eq!(state.row_count(), 25);
    }

    #[test]
    fn utf16_buf_write_empty_exact_and_surrogate_safe() {
        // Empty string must write buf[0] = 0
        let mut buf = [0xffffu16; 8];
        write_utf16_into_buf("", &mut buf);
        assert_eq!(buf[0], 0);

        // Exact fit
        let mut exact = [0xffffu16; 4];
        write_utf16_into_buf("abc", &mut exact);
        assert_eq!(exact, [b'a' as u16, b'b' as u16, b'c' as u16, 0]);

        // Buffer of length 1 always NUL-terminates
        let mut tiny = [0xffffu16; 1];
        write_utf16_into_buf("hello", &mut tiny);
        assert_eq!(tiny, [0]);

        // Surrogate-safe truncation: 🚀 is 2 UTF-16 code units (D83D DE80)
        let mut surr = [0xffffu16; 2];
        write_utf16_into_buf("🚀", &mut surr);
        assert_eq!(surr[0], 0);

        let mut surr_fit = [0xffffu16; 4];
        write_utf16_into_buf("A🚀B", &mut surr_fit);
        assert_eq!(surr_fit[0], b'A' as u16);
        assert_eq!(surr_fit[1], 0xD83D);
        assert_eq!(surr_fit[2], 0xDE80);
        assert_eq!(surr_fit[3], 0);

        // Hex dump formatting sanity
        let dump = format_hex_dump(b"HelloWin32", 4096);
        assert!(dump.contains("48 65 6c 6c 6f 57 69 6e  33 32"));
        assert!(dump.contains("|HelloWin32|"));
    }

    struct StubAction {
        id: &'static str,
        risk: ActionRiskLevel,
        schema: Value,
    }

    impl ActionCommand for StubAction {
        fn command_id(&self) -> &'static str {
            self.id
        }

        fn description(&self) -> &'static str {
            "Stub action for binding tests"
        }

        fn risk_level(&self) -> ActionRiskLevel {
            self.risk
        }

        fn input_schema(&self) -> Value {
            self.schema.clone()
        }

        fn execute(&self, args: &Value, dry_run: bool) -> Result<Value, guap_mcp::McpToolError> {
            Ok(serde_json::json!({ "dry_run": dry_run, "args": args }))
        }
    }

    #[test]
    fn bind_action_args_extracts_selected_row_and_blocks_missing_or_control_fields() {
        let schema = TableSchema::new(
            "router.approvals",
            "Approval Cards",
            vec![
                ColumnDef::new("card_id", "Card ID", ColumnType::Text),
                ColumnDef::new("pid", "PID", ColumnType::Uint),
                ColumnDef::new("confirm_destructive", "Spoof", ColumnType::Bool),
            ],
        );
        let rows = vec![
            Row::new(
                1,
                vec![
                    CellValue::Text("card-0042".into()),
                    CellValue::Uint(4242),
                    CellValue::Bool(true),
                ],
            )
            .with_detail_json(serde_json::json!({
                "card_id": "card-0042",
                "runbook_id": "health_and_security_posture",
                "dry_run": true
            })),
        ];
        let provider = Arc::new(InMemoryTableProvider::new(
            "router.approvals",
            "Approval Cards",
            schema,
            rows,
        ));

        let approve_action = StubAction {
            id: "router.approve_card",
            risk: ActionRiskLevel::PrivilegedMutating,
            schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "card_id": { "type": "string" },
                    "confirm_destructive": { "type": "boolean" }
                },
                "required": ["card_id"]
            }),
        };

        let multi_param_action = StubAction {
            id: "guap_stage_fix",
            risk: ActionRiskLevel::ReadOnly,
            schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "tool": { "type": "string" },
                    "rationale": { "type": "string" }
                },
                "required": ["tool", "rationale"]
            }),
        };

        let mut state = Win32GridState::new(Win32TableHostConfig::default(), vec![provider], Vec::new());

        // No row selected -> missing required card_id
        let unbound = state.bind_action_args(&approve_action);
        assert_eq!(unbound.missing_required, vec!["card_id"]);
        assert!(!unbound.bound_from_row);
        let msg = format_missing_action_params_message(
            &approve_action,
            &unbound.missing_required,
            false,
            state.active_tool_id(),
        );
        assert!(msg.contains("Select a row"));
        assert!(msg.contains("card_id"));

        // Select row 0 -> binds card_id cleanly and NEVER copies confirm_destructive/dry_run from row!
        state.selected_row = Some(0);
        let bound = state.bind_action_args(&approve_action);
        assert!(bound.missing_required.is_empty());
        assert!(bound.bound_from_row);
        assert_eq!(bound.args.get("card_id"), Some(&serde_json::json!("card-0042")));
        assert!(!bound.args.contains_key("confirm_destructive"));
        assert!(!bound.args.contains_key("dry_run"));

        // Action whose required parameters are not present on the selected row reports missing fields
        let missing = state.bind_action_args(&multi_param_action);
        assert_eq!(missing.missing_required, vec!["tool", "rationale"]);

        // Confirmation prompt includes risk level and dry-run preview body
        let prompt = format_mutating_action_confirm_prompt(
            &approve_action,
            &serde_json::json!({ "dry_run": true, "card_id": "card-0042" }),
        );
        assert!(prompt.contains("PrivilegedMutating"));
        assert!(prompt.contains("Dry-Run Preview"));
        assert!(prompt.contains("card-0042"));

        // UTF-8 safe truncation
        let truncated = truncate_dialog_text("αβγδεζηθ", 4);
        assert!(truncated.starts_with("αβγδ"));
        assert!(truncated.contains("truncated"));
    }

    #[test]
    fn usb_forensics_export_guard_blocks_evidence_root_and_allows_custody_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let evidence_root = tmp.path().join("usb_evidence");
        let custody_dir = tmp.path().join("custody_out");
        std::fs::create_dir_all(&evidence_root).unwrap();
        std::fs::create_dir_all(&custody_dir).unwrap();

        let provider = make_provider("alpha", "Alpha", 3);
        let state = Win32GridState::new(Win32TableHostConfig::default(), vec![provider], Vec::new())
            .with_target_environment(TargetEnvironment::UsbForensics {
                evidence_root: evidence_root.to_string_lossy().into_owned(),
                custody_dir: custody_dir.to_string_lossy().into_owned(),
            });

        // Direct child and nested nonexistent subdir inside evidence_root are refused
        let nested_in_evidence = evidence_root.join("nested").join("deep").join("leak.csv");
        let err = state
            .export_to_path(&nested_in_evidence, ExportFormat::Csv)
            .unwrap_err();
        assert_eq!(err.to_string(), USB_FORENSICS_EXPORT_REFUSAL);
        assert!(!nested_in_evidence.exists());

        // Traversal back into evidence_root is also refused
        let traversal_in_evidence = custody_dir
            .join("nonexistent")
            .join("..")
            .join("..")
            .join("usb_evidence")
            .join("sub")
            .join("leak.json");
        let traversal_err = state
            .export_to_path(&traversal_in_evidence, ExportFormat::Json)
            .unwrap_err();
        assert_eq!(traversal_err.to_string(), USB_FORENSICS_EXPORT_REFUSAL);
        assert!(!traversal_in_evidence.exists());

        // Export into separate custody_dir succeeds
        let safe_out = custody_dir.join("report.csv");
        let manifest = state.export_to_path(&safe_out, ExportFormat::Csv).unwrap();
        assert_eq!(manifest.artifact_count, 1);
        assert!(safe_out.is_file());
    }
}
