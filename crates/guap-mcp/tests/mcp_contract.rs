use std::io::Cursor;
use std::sync::Arc;

use guap_mcp::{
    ActionCommand, ActionRiskLevel, JsonRpcError, MCP_PROTOCOL_VERSION, McpServerRegistry, McpToolError, PolicyMode,
};
use guap_table::{
    CellValue, ColumnDef, ColumnType, InMemoryTableProvider, Row, TableData, TableError, TableProvider, TableQuery,
    TableSchema,
};
use serde_json::{Value, json};

struct EchoReadOnlyAction;

impl ActionCommand for EchoReadOnlyAction {
    fn command_id(&self) -> &'static str {
        "inspect_status"
    }

    fn description(&self) -> &'static str {
        "Read-only status check"
    }

    fn risk_level(&self) -> ActionRiskLevel {
        ActionRiskLevel::ReadOnly
    }

    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "target": { "type": "string" }
            }
        })
    }

    fn execute(&self, args: &Value, dry_run: bool) -> Result<Value, McpToolError> {
        Ok(json!({
            "status": "ok",
            "dry_run": dry_run,
            "target": args.get("target").cloned().unwrap_or(Value::Null),
        }))
    }
}

struct MutatingAction {
    risk: ActionRiskLevel,
    id: &'static str,
}

impl ActionCommand for MutatingAction {
    fn command_id(&self) -> &'static str {
        self.id
    }

    fn description(&self) -> &'static str {
        "Mutating test action"
    }

    fn risk_level(&self) -> ActionRiskLevel {
        self.risk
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
        let Some(path) = args.get("path").and_then(Value::as_str) else {
            return Err(McpToolError::InvalidParams("missing 'path'".into()));
        };
        Ok(json!({
            "executed": !dry_run,
            "dry_run": dry_run,
            "had_confirm_destructive": args.get("confirm_destructive").is_some(),
            "path": path,
            "risk": self.risk,
        }))
    }
}

fn build_registry(policy: PolicyMode) -> McpServerRegistry {
    let schema = TableSchema::new(
        "proc_list",
        "Processes",
        vec![
            ColumnDef::new("pid", "PID", ColumnType::Uint),
            ColumnDef::new("name", "Name", ColumnType::Text),
        ],
    );
    let rows = vec![
        Row::new(1, vec![CellValue::Uint(100), CellValue::Text("alpha.exe".into())]),
        Row::new(2, vec![CellValue::Uint(200), CellValue::Text("beta.exe".into())]),
        Row::new(3, vec![CellValue::Uint(300), CellValue::Text("gamma.exe".into())]),
    ];
    let provider = Arc::new(InMemoryTableProvider::new(
        "proc_list",
        "List synthetic processes",
        schema,
        rows,
    ));

    let mut reg = McpServerRegistry::new(policy).with_server_info("guap-test-mcp", "0.1.0");
    reg.register_table(provider);
    reg.register_action(Arc::new(EchoReadOnlyAction));
    reg.register_action(Arc::new(MutatingAction {
        risk: ActionRiskLevel::Mutating,
        id: "set_value",
    }));
    reg.register_action(Arc::new(MutatingAction {
        risk: ActionRiskLevel::PrivilegedMutating,
        id: "purge_system",
    }));
    reg
}

#[test]
fn protocol_initialize_ping_notifications_and_errors() {
    let reg = build_registry(PolicyMode::ReadOnlyOnly);

    // initialize -> 2024-11-05
    let init = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {}
        }))
        .unwrap();
    assert_eq!(init["result"]["protocolVersion"], MCP_PROTOCOL_VERSION);
    assert_eq!(init["result"]["serverInfo"]["name"], "guap-test-mcp");

    // ping -> {}
    let ping = reg
        .handle_jsonrpc_request(&json!({ "jsonrpc": "2.0", "id": 2, "method": "ping" }))
        .unwrap();
    assert_eq!(ping["result"], json!({}));

    // notifications/* -> None
    assert!(
        reg.handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }))
        .is_none()
    );

    // parse error (-32700)
    let parse_err = reg.handle_line("{bad json").unwrap();
    assert_eq!(parse_err["error"]["code"], JsonRpcError::PARSE_ERROR);

    // blank line -> None
    assert!(reg.handle_line("   ").is_none());

    // missing method (-32600)
    let invalid_req = reg
        .handle_jsonrpc_request(&json!({ "jsonrpc": "2.0", "id": 3 }))
        .unwrap();
    assert_eq!(invalid_req["error"]["code"], JsonRpcError::INVALID_REQUEST);

    // unknown method (-32601)
    let unknown_method = reg
        .handle_jsonrpc_request(&json!({ "jsonrpc": "2.0", "id": 4, "method": "bogus/op" }))
        .unwrap();
    assert_eq!(unknown_method["error"]["code"], JsonRpcError::METHOD_NOT_FOUND);
}

#[test]
fn tools_list_annotations_and_table_provider_query() {
    let reg = build_registry(PolicyMode::ReadOnlyOnly);
    let list_resp = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/list"
        }))
        .unwrap();
    let tools = list_resp["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 4);

    let proc_tool = tools.iter().find(|t| t["name"] == "proc_list").unwrap();
    assert_eq!(proc_tool["annotations"]["readOnlyHint"], true);
    assert_eq!(proc_tool["annotations"]["destructiveHint"], false);

    let mut_tool = tools.iter().find(|t| t["name"] == "set_value").unwrap();
    assert_eq!(mut_tool["annotations"]["readOnlyHint"], false);
    assert_eq!(mut_tool["annotations"]["destructiveHint"], true);
    assert!(mut_tool["inputSchema"]["properties"]["confirm_destructive"].is_object());

    // Call table tool with filter + sort + columns + limit
    let call_resp = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "proc_list",
                "arguments": {
                    "filter": "pid >= 200",
                    "sort": [{ "column": "pid", "direction": "desc" }],
                    "columns": ["name"],
                    "limit": 1
                }
            }
        }))
        .unwrap();
    assert_eq!(call_resp["result"]["isError"], false);
    let text = call_resp["result"]["content"][0]["text"].as_str().unwrap();
    let payload: Value = serde_json::from_str(text).unwrap();
    assert_eq!(payload["total_rows"], 2);
    assert_eq!(payload["returned_rows"], 1);
    assert_eq!(payload["rows"][0]["name"], "gamma.exe");
}

#[test]
fn policy_gates_enforce_32003_and_allow_confirmed_mutations() {
    let mut reg = build_registry(PolicyMode::ReadOnlyOnly);

    // ReadOnly action succeeds in ReadOnlyOnly
    let ro = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "inspect_status", "arguments": { "target": "disk0" } }
        }))
        .unwrap();
    assert_eq!(ro["result"]["isError"], false);

    // Mutating & PrivilegedMutating blocked in ReadOnlyOnly even with confirm_destructive=true or dry_run=true
    for action in ["set_value", "purge_system"] {
        let denied = reg
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": action,
                    "arguments": { "path": "C:\\tmp", "confirm_destructive": true }
                }
            }))
            .unwrap();
        assert_eq!(denied["error"]["code"], JsonRpcError::POLICY_DENIED);

        let denied_dry = reg
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 20,
                "method": "tools/call",
                "params": {
                    "name": action,
                    "arguments": { "path": "C:\\tmp", "dry_run": true }
                }
            }))
            .unwrap();
        assert_eq!(denied_dry["error"]["code"], JsonRpcError::POLICY_DENIED);
    }

    // Switch to AllowMutating
    reg.set_policy(PolicyMode::AllowMutating);

    // Missing confirm_destructive: true still returns -32003
    for action in ["set_value", "purge_system"] {
        let denied = reg
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": action,
                    "arguments": { "path": "C:\\tmp" }
                }
            }))
            .unwrap();
        assert_eq!(denied["error"]["code"], JsonRpcError::POLICY_DENIED);
    }

    // With dry_run: true -> succeeds under AllowMutating without confirm_destructive
    let dry_preview = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 40,
            "method": "tools/call",
            "params": {
                "name": "purge_system",
                "arguments": { "path": "C:\\tmp", "dry_run": true }
            }
        }))
        .unwrap();
    assert_eq!(dry_preview["result"]["isError"], false);
    let preview_body: Value =
        serde_json::from_str(dry_preview["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(preview_body["dry_run"], true);
    assert_eq!(preview_body["executed"], false);
    assert_eq!(preview_body["had_confirm_destructive"], false);

    // DryRunOnly allows dry_run=true previews (stripping confirm_destructive) but refuses live execution
    reg.set_policy(PolicyMode::DryRunOnly);
    let dry_only_ok = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 41,
            "method": "tools/call",
            "params": {
                "name": "purge_system",
                "arguments": { "path": "C:\\tmp", "dry_run": true, "confirm_destructive": true }
            }
        }))
        .unwrap();
    assert_eq!(dry_only_ok["result"]["isError"], false);
    let dry_only_body: Value =
        serde_json::from_str(dry_only_ok["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(dry_only_body["dry_run"], true);
    assert_eq!(dry_only_body["executed"], false);
    assert_eq!(dry_only_body["had_confirm_destructive"], false);

    let dry_only_denied = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 42,
            "method": "tools/call",
            "params": {
                "name": "purge_system",
                "arguments": { "path": "C:\\tmp", "confirm_destructive": true, "dry_run": false }
            }
        }))
        .unwrap();
    assert_eq!(dry_only_denied["error"]["code"], JsonRpcError::POLICY_DENIED);

    let dry_only_bad_type = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 43,
            "method": "tools/call",
            "params": {
                "name": "purge_system",
                "arguments": { "path": "C:\\tmp", "dry_run": "true" }
            }
        }))
        .unwrap();
    assert_eq!(dry_only_bad_type["error"]["code"], JsonRpcError::POLICY_DENIED);

    // Switch back to AllowMutating for confirmed execution check
    reg.set_policy(PolicyMode::AllowMutating);

    // With dry_run: true + confirm_destructive: true -> dry_run wins and confirm_destructive is stripped
    let allowed_dry = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "purge_system",
                "arguments": { "path": "C:\\tmp", "confirm_destructive": true, "dry_run": true }
            }
        }))
        .unwrap();
    assert_eq!(allowed_dry["result"]["isError"], false);
    let body: Value = serde_json::from_str(allowed_dry["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(body["dry_run"], true);
    assert_eq!(body["executed"], false);
    assert_eq!(body["had_confirm_destructive"], false);

    // Confirmed live execution (dry_run=false, confirm_destructive=true) succeeds under AllowMutating
    let allowed_live = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "purge_system",
                "arguments": { "path": "C:\\tmp", "confirm_destructive": true, "dry_run": false }
            }
        }))
        .unwrap();
    assert_eq!(allowed_live["result"]["isError"], false);
    let live_body: Value =
        serde_json::from_str(allowed_live["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(live_body["dry_run"], false);
    assert_eq!(live_body["executed"], true);
    assert_eq!(live_body["had_confirm_destructive"], true);
}

#[test]
fn stdio_frame_loop_processes_stream() {
    let reg = build_registry(PolicyMode::ReadOnlyOnly);
    let input = concat!(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#,
        "\n"
    );
    let mut output = Vec::new();
    reg.serve_reader_writer(Cursor::new(input.as_bytes()), &mut output)
        .unwrap();
    let out_str = String::from_utf8(output).unwrap();
    let lines: Vec<&str> = out_str.lines().collect();
    assert_eq!(lines.len(), 2);
    let r1: Value = serde_json::from_str(lines[0]).unwrap();
    let r2: Value = serde_json::from_str(lines[1]).unwrap();
    assert_eq!(r1["result"]["protocolVersion"], MCP_PROTOCOL_VERSION);
    assert_eq!(r2["id"], 2);
}

struct MutatingTableProvider {
    inner: InMemoryTableProvider,
}

impl TableProvider for MutatingTableProvider {
    fn tool_id(&self) -> &'static str {
        "mutating_proc"
    }

    fn description(&self) -> &'static str {
        "Mutating synthetic table provider"
    }

    fn schema(&self) -> TableSchema {
        self.inner.schema()
    }

    fn is_read_only(&self) -> bool {
        false
    }

    fn query(&self, req: &TableQuery) -> Result<TableData, TableError> {
        self.inner.query(req)
    }
}

#[test]
fn non_read_only_table_provider_exposes_confirm_destructive_and_enforces_32003() {
    let schema = TableSchema::new(
        "mutating_proc",
        "Mutating Table",
        vec![ColumnDef::new("id", "ID", ColumnType::Uint)],
    );
    let provider = Arc::new(MutatingTableProvider {
        inner: InMemoryTableProvider::new(
            "mutating_proc",
            "Mutating Table",
            schema,
            vec![Row::new(1, vec![CellValue::Uint(42)])],
        ),
    });

    let mut reg = McpServerRegistry::new(PolicyMode::ReadOnlyOnly);
    reg.register_table(provider);

    let list = reg
        .handle_jsonrpc_request(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }))
        .unwrap();
    let tool = &list["result"]["tools"][0];
    assert_eq!(tool["name"], "mutating_proc");
    assert_eq!(tool["annotations"]["readOnlyHint"], false);
    assert_eq!(tool["annotations"]["destructiveHint"], true);
    assert_eq!(
        tool["inputSchema"]["properties"]["confirm_destructive"]["type"],
        "boolean"
    );

    // Blocked under ReadOnlyOnly even with confirm_destructive=true
    let denied_ro = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "mutating_proc",
                "arguments": { "confirm_destructive": true }
            }
        }))
        .unwrap();
    assert_eq!(denied_ro["error"]["code"], JsonRpcError::POLICY_DENIED);

    // Blocked under DryRunOnly even with dry_run=true and confirm_destructive=true (tables lack dry_run semantics)
    reg.set_policy(PolicyMode::DryRunOnly);
    let denied_dry_only = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 25,
            "method": "tools/call",
            "params": {
                "name": "mutating_proc",
                "arguments": { "dry_run": true, "confirm_destructive": true }
            }
        }))
        .unwrap();
    assert_eq!(denied_dry_only["error"]["code"], JsonRpcError::POLICY_DENIED);

    // Under AllowMutating, missing confirm_destructive=true returns -32003
    reg.set_policy(PolicyMode::AllowMutating);
    let denied_no_confirm = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "mutating_proc",
                "arguments": {}
            }
        }))
        .unwrap();
    assert_eq!(denied_no_confirm["error"]["code"], JsonRpcError::POLICY_DENIED);

    // With confirm_destructive=true under AllowMutating -> succeeds
    let allowed = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "mutating_proc",
                "arguments": { "confirm_destructive": true }
            }
        }))
        .unwrap();
    assert_eq!(allowed["result"]["isError"], false);
    let payload: Value = serde_json::from_str(allowed["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(payload["total_rows"], 1);
    assert_eq!(payload["rows"][0]["id"], 42);
}
