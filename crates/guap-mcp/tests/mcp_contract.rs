#![forbid(unsafe_code)]

use std::io::Cursor;
use std::sync::Arc;

use guap_mcp::{
    ActionCommand, ActionRiskLevel, JsonRpcError, MCP_PROTOCOL_VERSION, McpServerRegistry, McpToolError, PolicyMode,
    RollbackSnapshot, RollbackStore,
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

    // Non-boolean dry_run under DryRunOnly still triggers -32003 policy refusal before -32602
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

    // ReadOnly action with non-boolean dry_run under DryRunOnly is not mutating, so returns -32602
    let dry_only_ro_bad_type = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 430,
            "method": "tools/call",
            "params": {
                "name": "inspect_status",
                "arguments": { "dry_run": "true" }
            }
        }))
        .unwrap();
    assert_eq!(dry_only_ro_bad_type["error"]["code"], JsonRpcError::INVALID_PARAMS);

    // Switch back to AllowMutating for confirmed execution check
    reg.set_policy(PolicyMode::AllowMutating);

    // Non-boolean dry_run MUST return -32602 even when confirm_destructive=true under AllowMutating
    let live_bad_dry_run = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 44,
            "method": "tools/call",
            "params": {
                "name": "purge_system",
                "arguments": { "path": "C:\\tmp", "dry_run": "true", "confirm_destructive": true }
            }
        }))
        .unwrap();
    assert_eq!(live_bad_dry_run["error"]["code"], JsonRpcError::INVALID_PARAMS);

    // Non-boolean confirm_destructive MUST also return -32602 under AllowMutating
    let live_bad_confirm = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 45,
            "method": "tools/call",
            "params": {
                "name": "purge_system",
                "arguments": { "path": "C:\\tmp", "confirm_destructive": "true" }
            }
        }))
        .unwrap();
    assert_eq!(live_bad_confirm["error"]["code"], JsonRpcError::INVALID_PARAMS);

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

#[test]
fn notifications_identified_by_missing_id_and_bounded_reader_rejects_oversized_lines() {
    let reg = build_registry(PolicyMode::ReadOnlyOnly);

    // JSON-RPC 2.0 notification (any method without "id") produces no response
    assert!(
        reg.handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "method": "ping"
        }))
        .is_none()
    );
    assert!(
        reg.handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "method": "custom/progress",
            "params": { "pct": 50 }
        }))
        .is_none()
    );

    // Request WITH "id" is NOT a notification even if method starts with "notifications/"
    let notif_with_id = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 77,
            "method": "notifications/initialized"
        }))
        .unwrap();
    assert_eq!(notif_with_id["id"], 77);
    assert_eq!(notif_with_id["error"]["code"], JsonRpcError::METHOD_NOT_FOUND);

    // Request with explicit "id": null is still a request and gets a response
    let null_id_ping = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": null,
            "method": "ping"
        }))
        .unwrap();
    assert_eq!(null_id_ping["id"], Value::Null);
    assert_eq!(null_id_ping["result"], json!({}));

    // Bounded reader rejects oversized line with -32600 and still processes subsequent valid lines
    let oversized = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"ping","params":{{"pad":"{}"}}}}"#,
        "x".repeat(512)
    );
    let stream = format!("{oversized}\n{{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}}\n");
    let mut output = Vec::new();
    reg.serve_reader_writer_with_limit(Cursor::new(stream.as_bytes()), &mut output, 128)
        .unwrap();
    let out_str = String::from_utf8(output).unwrap();
    let lines: Vec<&str> = out_str.lines().collect();
    assert_eq!(lines.len(), 2);
    let r1: Value = serde_json::from_str(lines[0]).unwrap();
    let r2: Value = serde_json::from_str(lines[1]).unwrap();
    assert_eq!(r1["error"]["code"], JsonRpcError::INVALID_REQUEST);
    assert_eq!(r2["id"], 2);
    assert_eq!(r2["result"], json!({}));
}

#[test]
fn duplicate_table_and_action_names_cannot_shadow_each_other() {
    let mut reg = build_registry(PolicyMode::AllowMutating);
    let initial_count = reg.list_tools().as_array().unwrap().len();

    // Action colliding with existing table "proc_list" is rejected
    let colliding_action = Arc::new(MutatingAction {
        risk: ActionRiskLevel::Mutating,
        id: "proc_list",
    });
    assert!(reg.try_register_action(colliding_action.clone()).is_err());
    reg.register_action(colliding_action);

    // Table colliding with existing action "set_value" is rejected
    let colliding_table = Arc::new(InMemoryTableProvider::new(
        "set_value",
        "Colliding table",
        TableSchema::new(
            "set_value",
            "Colliding",
            vec![ColumnDef::new("id", "ID", ColumnType::Uint)],
        ),
        Vec::new(),
    ));
    assert!(reg.try_register_table(colliding_table.clone()).is_err());
    reg.register_table(colliding_table);

    // tools/list must have no duplicate names and exact original count
    let tools = reg.list_tools();
    let arr = tools.as_array().unwrap();
    assert_eq!(arr.len(), initial_count);
    let names: std::collections::BTreeSet<&str> = arr.iter().filter_map(|t| t["name"].as_str()).collect();
    assert_eq!(names.len(), initial_count);
}

#[test]
fn policy_mode_from_flags_and_rollback_store_contract() {
    assert_eq!(PolicyMode::from_flags(false, false), PolicyMode::ReadOnlyOnly);
    assert_eq!(PolicyMode::from_flags(true, false), PolicyMode::AllowMutating);
    assert_eq!(PolicyMode::from_flags(false, true), PolicyMode::DryRunOnly);
    // dry_run_only is fail-safer and wins over allow_mutating
    assert_eq!(PolicyMode::from_flags(true, true), PolicyMode::DryRunOnly);
    assert!(!PolicyMode::ReadOnlyOnly.allows_dry_run_preview());
    assert!(PolicyMode::DryRunOnly.allows_dry_run_preview());
    assert!(!PolicyMode::DryRunOnly.allows_live_mutation());
    assert!(PolicyMode::AllowMutating.allows_live_mutation());

    let store = RollbackStore::in_memory();
    let snap = RollbackSnapshot::new(
        "set_value",
        "C:\\tmp\\demo.cfg",
        json!({ "old": "alpha" }),
        "Restore old=alpha",
        true,
    );
    let saved = store.record(snap.clone()).unwrap();
    assert_eq!(store.get(&saved.snapshot_id).unwrap(), Some(snap));
}

struct StrictRollableAction;

impl ActionCommand for StrictRollableAction {
    fn command_id(&self) -> &'static str {
        "strict_svc_toggle"
    }

    fn description(&self) -> &'static str {
        "Strict-schema reversible service toggle"
    }

    fn risk_level(&self) -> ActionRiskLevel {
        ActionRiskLevel::Mutating
    }

    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "service": { "type": "string", "minLength": 1 },
                "enabled": { "type": "boolean" }
            },
            "required": ["service"],
            "additionalProperties": false
        })
    }

    fn execute(&self, args: &Value, dry_run: bool) -> Result<Value, McpToolError> {
        Ok(json!({
            "service": args["service"],
            "enabled": args.get("enabled").cloned().unwrap_or(json!(true)),
            "dry_run": dry_run
        }))
    }

    fn supports_rollback(&self) -> bool {
        true
    }

    fn rollback(&self, snapshot: &RollbackSnapshot, dry_run: bool) -> Result<Value, McpToolError> {
        Ok(json!({
            "rolled_back": !dry_run,
            "dry_run": dry_run,
            "snapshot_id": snapshot.snapshot_id,
            "target": snapshot.target,
            "before_state": snapshot.before_state,
        }))
    }
}

#[test]
fn action_dispatch_validates_augmented_schema_with_32003_precedence() {
    let mut reg = McpServerRegistry::new(PolicyMode::ReadOnlyOnly);
    reg.register_action(Arc::new(EchoReadOnlyAction));
    reg.register_action(Arc::new(StrictRollableAction));

    // ReadOnlyOnly returns -32003 BEFORE -32602 even when dry_run is malformed or required fields are missing
    let ro_bad_dry = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 100,
            "method": "tools/call",
            "params": {
                "name": "strict_svc_toggle",
                "arguments": { "dry_run": "bad" }
            }
        }))
        .unwrap();
    assert_eq!(ro_bad_dry["error"]["code"], JsonRpcError::POLICY_DENIED);

    // forensic_lock also returns -32003 before -32602
    let mut locked_reg = McpServerRegistry::new_forensic_locked(Vec::new());
    locked_reg.register_action(Arc::new(StrictRollableAction));
    let locked_bad = locked_reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 101,
            "method": "tools/call",
            "params": {
                "name": "strict_svc_toggle",
                "arguments": { "dry_run": "bad", "unknown": 1 }
            }
        }))
        .unwrap();
    assert_eq!(locked_bad["error"]["code"], JsonRpcError::POLICY_DENIED);

    // DryRunOnly + dry_run: false + missing required fields -> -32003 before schema check
    reg.set_policy(PolicyMode::DryRunOnly);
    let dry_only_live_invalid = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 102,
            "method": "tools/call",
            "params": {
                "name": "strict_svc_toggle",
                "arguments": {}
            }
        }))
        .unwrap();
    assert_eq!(dry_only_live_invalid["error"]["code"], JsonRpcError::POLICY_DENIED);

    // DryRunOnly + non-boolean dry_run on mutating tool -> -32003 before -32602
    let dry_only_bad_dry_type = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 1020,
            "method": "tools/call",
            "params": {
                "name": "strict_svc_toggle",
                "arguments": { "dry_run": "bad", "extra": 123 }
            }
        }))
        .unwrap();
    assert_eq!(dry_only_bad_dry_type["error"]["code"], JsonRpcError::POLICY_DENIED);

    // DryRunOnly + dry_run: true + missing required / unknown field -> -32602
    let dry_only_preview_invalid = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 103,
            "method": "tools/call",
            "params": {
                "name": "strict_svc_toggle",
                "arguments": { "dry_run": true, "extra": 123 }
            }
        }))
        .unwrap();
    assert_eq!(dry_only_preview_invalid["error"]["code"], JsonRpcError::INVALID_PARAMS);

    // AllowMutating + dry_run + confirm_destructive pass additionalProperties: false via augmented schema
    reg.set_policy(PolicyMode::AllowMutating);
    let valid_live = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 104,
            "method": "tools/call",
            "params": {
                "name": "strict_svc_toggle",
                "arguments": {
                    "service": "Spooler",
                    "enabled": null,
                    "dry_run": false,
                    "confirm_destructive": true
                }
            }
        }))
        .unwrap();
    assert_eq!(valid_live["result"]["isError"], false);

    // Unknown extra key still rejected with -32602 even when confirm_destructive=true
    let extra_key = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 105,
            "method": "tools/call",
            "params": {
                "name": "strict_svc_toggle",
                "arguments": {
                    "service": "Spooler",
                    "dry_run": false,
                    "confirm_destructive": true,
                    "bogus": "nope"
                }
            }
        }))
        .unwrap();
    assert_eq!(extra_key["error"]["code"], JsonRpcError::INVALID_PARAMS);
}

#[test]
fn initialize_advertises_guap_rollback_and_dispatch_enforces_contract() {
    let mut reg = build_registry(PolicyMode::ReadOnlyOnly);
    let rollable = Arc::new(StrictRollableAction);
    assert!(rollable.supports_rollback());
    assert!(!EchoReadOnlyAction.supports_rollback());
    reg.register_action(rollable);

    // initialize advertises experimental.guapRollback = true
    let init = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 200,
            "method": "initialize",
            "params": {}
        }))
        .unwrap();
    assert_eq!(init["result"]["capabilities"]["experimental"]["guapRollback"], true);

    let restorable_snap = RollbackSnapshot::new(
        "strict_svc_toggle",
        "Spooler",
        json!({ "enabled": false }),
        "Restore Spooler enabled=false",
        true,
    )
    .with_snapshot_id("rb-test-001");

    // 1. ReadOnlyOnly blocks guap/rollback with -32003 even on malformed snapshot / bad dry_run
    let ro_denied = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 201,
            "method": "guap/rollback",
            "params": { "snapshot": "malformed", "dry_run": "bad" }
        }))
        .unwrap();
    assert_eq!(ro_denied["error"]["code"], JsonRpcError::POLICY_DENIED);

    // forensic_lock also blocks guap/rollback with -32003
    let mut locked = McpServerRegistry::new_forensic_locked(Vec::new());
    locked.register_action(Arc::new(StrictRollableAction));
    let lock_denied = locked
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 202,
            "method": "guap/rollback",
            "params": { "snapshot": restorable_snap, "dry_run": true }
        }))
        .unwrap();
    assert_eq!(lock_denied["error"]["code"], JsonRpcError::POLICY_DENIED);

    // 2. DryRunOnly enforces -32003 when dry_run != true BEFORE snapshot/restorable checks (-32602);
    //    when dry_run=true is supplied, rejects missing/non-restorable snapshot (-32602) and permits valid preview.
    reg.set_policy(PolicyMode::DryRunOnly);
    let missing_dry_run_and_snap = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 203,
            "method": "guap/rollback",
            "params": {}
        }))
        .unwrap();
    assert_eq!(missing_dry_run_and_snap["error"]["code"], JsonRpcError::POLICY_DENIED);

    let bad_dry_and_malformed_snap = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 2031,
            "method": "guap/rollback",
            "params": { "snapshot": "malformed", "dry_run": "true" }
        }))
        .unwrap();
    assert_eq!(bad_dry_and_malformed_snap["error"]["code"], JsonRpcError::POLICY_DENIED);

    let non_restorable = RollbackSnapshot::non_restorable("strict_svc_toggle", "Spooler", json!({}), "irreversible");
    let non_rest_no_dry = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 2032,
            "method": "guap/rollback",
            "params": { "snapshot": non_restorable, "dry_run": false }
        }))
        .unwrap();
    assert_eq!(non_rest_no_dry["error"]["code"], JsonRpcError::POLICY_DENIED);

    let missing_snap_with_dry = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 2033,
            "method": "guap/rollback",
            "params": { "dry_run": true }
        }))
        .unwrap();
    assert_eq!(missing_snap_with_dry["error"]["code"], JsonRpcError::INVALID_PARAMS);

    let non_rest_err = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 204,
            "method": "guap/rollback",
            "params": { "snapshot": non_restorable, "dry_run": true }
        }))
        .unwrap();
    assert_eq!(non_rest_err["error"]["code"], JsonRpcError::INVALID_PARAMS);

    let dry_denied = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 205,
            "method": "guap/rollback",
            "params": { "snapshot": restorable_snap, "dry_run": false }
        }))
        .unwrap();
    assert_eq!(dry_denied["error"]["code"], JsonRpcError::POLICY_DENIED);

    let dry_ok = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 206,
            "method": "guap/rollback",
            "params": { "snapshot": restorable_snap, "dry_run": true }
        }))
        .unwrap();
    assert_eq!(dry_ok["result"]["isError"], false);
    assert_eq!(dry_ok["result"]["structuredContent"]["dry_run"], true);
    assert_eq!(dry_ok["result"]["structuredContent"]["rolled_back"], false);
    let text_val: Value = serde_json::from_str(dry_ok["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(text_val, dry_ok["result"]["structuredContent"]);

    // 3. AllowMutating requires confirm_destructive=true unless dry_run=true (even for ReadOnly action!)
    reg.set_policy(PolicyMode::AllowMutating);
    let ro_action_snap = RollbackSnapshot::new("inspect_status", "disk0", json!({}), "hint", true);
    let ro_needs_confirm = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 207,
            "method": "guap/rollback",
            "params": { "snapshot": ro_action_snap }
        }))
        .unwrap();
    assert_eq!(ro_needs_confirm["error"]["code"], JsonRpcError::POLICY_DENIED);

    // Default ActionCommand::rollback returns ExecutionFailed -> -32603 when confirmed
    let default_unimpl = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 208,
            "method": "guap/rollback",
            "params": { "snapshot": ro_action_snap, "confirm_destructive": true }
        }))
        .unwrap();
    assert_eq!(default_unimpl["error"]["code"], JsonRpcError::INTERNAL_ERROR);

    // Unknown action returns -32601
    let unknown_snap = RollbackSnapshot::new("no_such_tool", "x", json!({}), "hint", true);
    let unknown_err = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 209,
            "method": "guap/rollback",
            "params": { "snapshot": unknown_snap, "confirm_destructive": true }
        }))
        .unwrap();
    assert_eq!(unknown_err["error"]["code"], JsonRpcError::METHOD_NOT_FOUND);

    // Non-bool confirm_destructive returns -32602
    let bad_confirm = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 210,
            "method": "guap/rollback",
            "params": { "snapshot": restorable_snap, "confirm_destructive": "yes" }
        }))
        .unwrap();
    assert_eq!(bad_confirm["error"]["code"], JsonRpcError::INVALID_PARAMS);

    // Unissued/forged live rollback snapshot is rejected (-32003)
    let forged_err = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 2110,
            "method": "guap/rollback",
            "params": { "snapshot": restorable_snap, "dry_run": false, "confirm_destructive": true }
        }))
        .unwrap();
    assert_eq!(forged_err["error"]["code"], JsonRpcError::POLICY_DENIED);

    // Registering the server-issued snapshot permits one confirmed live rollback
    reg.register_issued_snapshot(restorable_snap.clone());
    let live_ok = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 211,
            "method": "guap/rollback",
            "params": { "snapshot": restorable_snap, "dry_run": false, "confirm_destructive": true }
        }))
        .unwrap();
    assert_eq!(live_ok["result"]["isError"], false);
    assert_eq!(live_ok["result"]["structuredContent"]["rolled_back"], true);
    assert_eq!(live_ok["result"]["structuredContent"]["snapshot_id"], "rb-test-001");

    // Replaying the already-consumed snapshot is rejected (-32003)
    let replay_err = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 212,
            "method": "guap/rollback",
            "params": { "snapshot": restorable_snap, "dry_run": false, "confirm_destructive": true }
        }))
        .unwrap();
    assert_eq!(replay_err["error"]["code"], JsonRpcError::POLICY_DENIED);
}

#[test]
fn table_provider_validates_schema_and_accepts_string_or_array_sort() {
    let mut reg = build_registry(PolicyMode::ReadOnlyOnly);
    let mut_schema = TableSchema::new(
        "mutating_proc",
        "Mutating Table",
        vec![ColumnDef::new("id", "ID", ColumnType::Uint)],
    );
    reg.register_table(Arc::new(MutatingTableProvider {
        inner: InMemoryTableProvider::new(
            "mutating_proc",
            "Mutating Table",
            mut_schema,
            vec![Row::new(1, vec![CellValue::Uint(42)])],
        ),
    }));

    // 1. tools/list schema advertises sort union ["string", "array"] and additionalProperties: false
    let list_resp = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 300,
            "method": "tools/list"
        }))
        .unwrap();
    let tools = list_resp["result"]["tools"].as_array().unwrap();
    let proc_tool = tools.iter().find(|t| t["name"] == "proc_list").unwrap();
    assert_eq!(
        proc_tool["inputSchema"]["properties"]["sort"]["type"],
        json!(["string", "array"])
    );
    assert_eq!(proc_tool["inputSchema"]["additionalProperties"], false);
    assert!(proc_tool["inputSchema"]["properties"].get("dry_run").is_none());

    // 2. Both string sort and array sort succeed on ReadOnly TableProvider
    let str_sort = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 301,
            "method": "tools/call",
            "params": {
                "name": "proc_list",
                "arguments": { "sort": "pid:desc" }
            }
        }))
        .unwrap();
    assert_eq!(str_sort["result"]["isError"], false);
    let str_payload: Value = serde_json::from_str(str_sort["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(str_payload["rows"][0]["pid"], 300);

    let arr_sort = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 302,
            "method": "tools/call",
            "params": {
                "name": "proc_list",
                "arguments": { "sort": [{ "column": "pid", "direction": "desc" }] }
            }
        }))
        .unwrap();
    assert_eq!(arr_sort["result"]["isError"], false);
    let arr_payload: Value = serde_json::from_str(arr_sort["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(arr_payload["rows"][0]["pid"], 300);

    // 3. Invalid arguments are rejected with -32602 (INVALID_PARAMS)
    for (idx, bad_args) in [
        json!({ "bogus": 1 }),
        json!({ "dry_run": false }),
        json!({ "sort": 123 }),
        json!({ "sort": [{ "column": "unknown" }] }),
        json!({ "columns": ["unknown"] }),
        json!({ "limit": 0 }),
        json!({ "offset": -1 }),
    ]
    .into_iter()
    .enumerate()
    {
        let resp = reg
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 310 + idx as i64,
                "method": "tools/call",
                "params": {
                    "name": "proc_list",
                    "arguments": bad_args
                }
            }))
            .unwrap();
        assert_eq!(
            resp["error"]["code"],
            JsonRpcError::INVALID_PARAMS,
            "expected -32602 for case {idx}"
        );
    }

    // 4. -32003 (POLICY_DENIED) takes precedence over -32602 on mutating TableProvider
    let ro_mut = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 320,
            "method": "tools/call",
            "params": {
                "name": "mutating_proc",
                "arguments": { "bogus": 1 }
            }
        }))
        .unwrap();
    assert_eq!(ro_mut["error"]["code"], JsonRpcError::POLICY_DENIED);

    reg.set_policy(PolicyMode::DryRunOnly);
    let dry_only_mut = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 321,
            "method": "tools/call",
            "params": {
                "name": "mutating_proc",
                "arguments": { "bogus": 1, "dry_run": true, "confirm_destructive": true }
            }
        }))
        .unwrap();
    assert_eq!(dry_only_mut["error"]["code"], JsonRpcError::POLICY_DENIED);

    // Under AllowMutating without confirm_destructive -> -32003 before -32602
    reg.set_policy(PolicyMode::AllowMutating);
    let allow_no_confirm = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 322,
            "method": "tools/call",
            "params": {
                "name": "mutating_proc",
                "arguments": { "bogus": 1 }
            }
        }))
        .unwrap();
    assert_eq!(allow_no_confirm["error"]["code"], JsonRpcError::POLICY_DENIED);

    // Under AllowMutating WITH confirm_destructive=true -> schema check catches bogus key (-32602)
    let allow_confirmed_bogus = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 323,
            "method": "tools/call",
            "params": {
                "name": "mutating_proc",
                "arguments": { "bogus": 1, "confirm_destructive": true }
            }
        }))
        .unwrap();
    assert_eq!(allow_confirmed_bogus["error"]["code"], JsonRpcError::INVALID_PARAMS);
}

struct DeclaredWritePathsAction;

impl ActionCommand for DeclaredWritePathsAction {
    fn command_id(&self) -> &'static str {
        "custom_mutate"
    }

    fn description(&self) -> &'static str {
        "Mutating action with custom/schema/trait write target paths"
    }

    fn risk_level(&self) -> ActionRiskLevel {
        ActionRiskLevel::Mutating
    }

    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "inifile": { "type": "string" },
                "shortcut": { "type": "string" },
                "shortcut_path": { "type": "string" },
                "shortcut_paths": { "type": "array", "items": { "type": "string" } },
                "paths": { "type": "array", "items": { "type": "string" } },
                "targets": { "type": "array", "items": { "type": "string" } },
                "extra_args": { "type": "array", "items": { "type": "string" } },
                "load_job": { "type": "string" },
                "save_job": { "type": "string" },
                "log_path": { "type": "string" },
                "destination_dir": { "type": "string" },
                "store_dir": { "type": "string" },
                "checkpoint_file": { "type": "string" },
                "timeline_output": { "type": "string" },
                "root": { "type": "string" },
                "mount_point": { "type": "string" },
                "db_path": { "type": "string" },
                "schema_marked_dest": { "type": "string", "x-guap-write-path": true },
                "trait_only_dest": { "type": "string" }
            }
        })
    }

    fn execute(&self, _args: &Value, dry_run: bool) -> Result<Value, McpToolError> {
        Ok(json!({ "ok": true, "dry_run": dry_run }))
    }

    fn write_target_paths(&self, args: &Value) -> Vec<std::path::PathBuf> {
        args.get("trait_only_dest")
            .and_then(Value::as_str)
            .map(std::path::PathBuf::from)
            .into_iter()
            .collect()
    }

    fn supports_rollback(&self) -> bool {
        true
    }

    fn rollback(&self, _snapshot: &RollbackSnapshot, dry_run: bool) -> Result<Value, McpToolError> {
        Ok(json!({ "rolled_back": !dry_run }))
    }

    fn rollback_target_paths(&self, snapshot: &RollbackSnapshot) -> Vec<std::path::PathBuf> {
        snapshot
            .before_state
            .get("trait_rollback_dest")
            .and_then(Value::as_str)
            .map(std::path::PathBuf::from)
            .into_iter()
            .collect()
    }
}

#[test]
fn protected_roots_block_ads_device_paths_and_extended_write_keys() {
    let tmp = tempfile::tempdir().unwrap();
    let evidence_dir = tmp.path().join("evidence");
    let safe_dir = tmp.path().join("safe");
    std::fs::create_dir_all(&evidence_dir).unwrap();
    std::fs::create_dir_all(&safe_dir).unwrap();

    let mut reg = McpServerRegistry::new(PolicyMode::AllowMutating).with_protected_roots(vec![evidence_dir.clone()]);
    reg.register_action(Arc::new(DeclaredWritePathsAction));

    let ev_file = evidence_dir.join("target.bin").to_string_lossy().into_owned();
    let safe_file = safe_dir.join("ok.bin").to_string_lossy().into_owned();

    // Every newly covered write parameter pointing into protected evidence_dir must be denied (-32003)
    let cases = vec![
        json!({ "inifile": ev_file, "confirm_destructive": true }),
        json!({ "shortcut": ev_file, "confirm_destructive": true }),
        json!({ "shortcut_path": ev_file, "confirm_destructive": true }),
        json!({ "shortcut_paths": [ev_file], "confirm_destructive": true }),
        json!({ "paths": [ev_file], "confirm_destructive": true }),
        json!({ "targets": [ev_file], "confirm_destructive": true }),
        json!({ "extra_args": [format!("/LOG:{ev_file}")], "confirm_destructive": true }),
        json!({ "load_job": ev_file, "confirm_destructive": true }),
        json!({ "save_job": ev_file, "confirm_destructive": true }),
        json!({ "log_path": ev_file, "confirm_destructive": true }),
        json!({ "destination_dir": ev_file, "confirm_destructive": true }),
        json!({ "store_dir": ev_file, "confirm_destructive": true }),
        json!({ "checkpoint_file": ev_file, "confirm_destructive": true }),
        json!({ "timeline_output": ev_file, "confirm_destructive": true }),
        json!({ "root": ev_file, "confirm_destructive": true }),
        json!({ "mount_point": ev_file, "confirm_destructive": true }),
        json!({ "db_path": ev_file, "confirm_destructive": true }),
        json!({ "schema_marked_dest": ev_file, "confirm_destructive": true }),
        json!({ "trait_only_dest": ev_file, "confirm_destructive": true }),
        // NTFS ADS, Win32/NT device namespace prefixes, and reserved device names must be denied
        json!({ "destination_dir": r"C:\safe\file.txt:ads", "confirm_destructive": true }),
        json!({ "destination_dir": r"C:\evidence:ads", "confirm_destructive": true }),
        json!({ "destination_dir": r"\\.\PhysicalDrive0", "confirm_destructive": true }),
        json!({ "destination_dir": r"\??\C:\safe\out.txt", "confirm_destructive": true }),
        json!({ "destination_dir": r"\\?\GLOBALROOT\Device\HarddiskVolume1\x", "confirm_destructive": true }),
        json!({ "destination_dir": r"C:\safe\COM1.txt", "confirm_destructive": true }),
        json!({ "destination_dir": r"C:\safe\NUL", "confirm_destructive": true }),
    ];

    for (idx, args) in cases.into_iter().enumerate() {
        let resp = reg
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 900 + idx as i64,
                "method": "tools/call",
                "params": { "name": "custom_mutate", "arguments": args }
            }))
            .unwrap();
        assert_eq!(
            resp["error"]["code"],
            JsonRpcError::POLICY_DENIED,
            "expected -32003 for protected-root case {idx}"
        );
    }

    // Benign extra_args flags and safe write path succeed
    let ok_resp = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 950,
            "method": "tools/call",
            "params": {
                "name": "custom_mutate",
                "arguments": {
                    "destination_dir": safe_file,
                    "extra_args": ["/MIR", "/COPYALL"],
                    "confirm_destructive": true
                }
            }
        }))
        .unwrap();
    assert_eq!(ok_resp["result"]["isError"], false);

    // Rollback targeting protected path via ActionCommand::rollback_target_paths must be denied
    let snap = RollbackSnapshot::new(
        "custom_mutate",
        "safe_target",
        json!({ "trait_rollback_dest": ev_file }),
        "restore",
        true,
    );
    reg.register_issued_snapshot(snap.clone());
    let rb_denied = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 951,
            "method": "guap/rollback",
            "params": { "snapshot": snap, "dry_run": true }
        }))
        .unwrap();
    assert_eq!(rb_denied["error"]["code"], JsonRpcError::POLICY_DENIED);

    // Rollback targeting protected path via expanded ROLLBACK_PATH_KEYS must be denied
    let snap2 = RollbackSnapshot::new(
        "custom_mutate",
        "safe_target",
        json!({ "shortcut_path": ev_file }),
        "restore",
        true,
    );
    let rb_denied2 = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 952,
            "method": "guap/rollback",
            "params": { "snapshot": snap2, "dry_run": true }
        }))
        .unwrap();
    assert_eq!(rb_denied2["error"]["code"], JsonRpcError::POLICY_DENIED);
}
