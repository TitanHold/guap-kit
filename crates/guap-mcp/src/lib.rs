#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};
use std::sync::Arc;

use guap_table::{FilterExpr, GuapQuery, SortDirection, TableData, TableError, TableProvider, TableQuery, TableSchema};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use thiserror::Error;

pub const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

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
}

pub struct McpServerRegistry {
    server_name: String,
    server_version: String,
    policy: PolicyMode,
    tables: BTreeMap<String, Arc<dyn TableProvider>>,
    actions: BTreeMap<String, Arc<dyn ActionCommand>>,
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
            policy,
            tables: BTreeMap::new(),
            actions: BTreeMap::new(),
        }
    }

    pub fn with_server_info(mut self, name: impl Into<String>, version: impl Into<String>) -> Self {
        self.server_name = name.into();
        self.server_version = version.into();
        self
    }

    pub fn policy(&self) -> PolicyMode {
        self.policy
    }

    pub fn set_policy(&mut self, policy: PolicyMode) {
        self.policy = policy;
    }

    pub fn register_table(&mut self, provider: Arc<dyn TableProvider>) {
        self.tables.insert(provider.tool_id().to_string(), provider);
    }

    pub fn register_action(&mut self, action: Arc<dyn ActionCommand>) {
        self.actions.insert(action.command_id().to_string(), action);
    }

    pub fn list_tools(&self) -> Value {
        let mut tools = Vec::with_capacity(self.tables.len() + self.actions.len());

        for (name, provider) in &self.tables {
            let schema = provider.schema();
            let read_only = provider.is_read_only();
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
                    "type": "array",
                    "description": "Sort clauses as [{ column, direction }]",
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
            tools.push(json!({
                "name": name,
                "description": provider.description(),
                "annotations": {
                    "readOnlyHint": read_only,
                    "destructiveHint": !read_only,
                },
                "inputSchema": {
                    "type": "object",
                    "properties": Value::Object(properties),
                    "additionalProperties": false
                }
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
            let schema = provider.schema();
            let query = parse_table_query(&schema, &normalized_args)?;
            let data = provider.query(&query).map_err(McpToolError::from)?;
            return Ok(serialize_table_data(&data));
        }

        if let Some(action) = self.actions.get(name) {
            let dry_run = normalized_args.get("dry_run").and_then(Value::as_bool).unwrap_or(false);
            if action.risk_level().is_mutating() {
                self.enforce_mutating_gate(name, &normalized_args, dry_run)?;
            }
            let mut exec_args = normalized_args;
            if (dry_run || self.policy != PolicyMode::AllowMutating)
                && let Some(obj) = exec_args.as_object_mut()
            {
                obj.remove("confirm_destructive");
            }
            return action.execute(&exec_args, dry_run).map_err(JsonRpcError::from);
        }

        Err(JsonRpcError::method_not_found(format!("unknown tool '{name}'")))
    }

    fn enforce_mutating_gate(&self, tool_name: &str, args: &Value, dry_run: bool) -> Result<(), JsonRpcError> {
        match self.policy {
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
                let confirmed = args
                    .get("confirm_destructive")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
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

        if method.starts_with("notifications/") {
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
                        "tools": {}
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
            other => Some(jsonrpc_error_response(
                id,
                JsonRpcError::method_not_found(format!("Method not found: '{other}'")),
            )),
        }
    }

    pub fn handle_line(&self, line: &str) -> Option<Value> {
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

    pub fn serve_reader_writer<R: BufRead, W: Write>(&self, reader: R, mut writer: W) -> anyhow::Result<()> {
        for line_res in reader.lines() {
            let line = line_res?;
            if let Some(resp) = self.handle_line(&line) {
                let encoded = serde_json::to_string(&resp)?;
                writeln!(writer, "{encoded}")?;
                writer.flush()?;
            }
        }
        Ok(())
    }

    pub fn serve_stdio(&self) -> anyhow::Result<()> {
        tracing::info!(
            server = %self.server_name,
            version = %self.server_version,
            policy = ?self.policy,
            "starting MCP stdio server"
        );
        let stdin = io::stdin();
        let stdout = io::stdout();
        self.serve_reader_writer(stdin.lock(), stdout.lock())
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
}
