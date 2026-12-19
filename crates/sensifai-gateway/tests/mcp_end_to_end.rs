//! The gateway as an agent sees it: a real MCP client talking to the server, in-process and
//! through the `ergon-mcp` binary over stdio.

mod support;

use std::process::Stdio;

use rmcp::ServiceExt;
use rmcp::model::{CallToolRequestParams, CallToolResult};
use serde_json::{Value, json};

use sensifai_gateway::ErgonMcpServer;
use support::*;

fn args(v: Value) -> serde_json::Map<String, Value> {
    v.as_object().unwrap().clone()
}

fn structured(r: &CallToolResult) -> Value {
    r.structured_content.clone().expect("structured content")
}

#[tokio::test]
async fn agent_sees_the_catalogue_and_works_within_its_grants() {
    let h = Harness::new(demo_permissions());
    let auth = h.login(AGENT_TOKEN).await;
    let (server_io, client_io) = tokio::io::duplex(64 * 1024);
    let server = ErgonMcpServer::new(h.gateway.clone(), auth);
    let server_task = tokio::spawn(async move {
        server
            .serve(server_io)
            .await
            .unwrap()
            .waiting()
            .await
            .unwrap();
    });
    let client = ().serve(client_io).await.unwrap();

    let info = client.peer_info().unwrap();
    assert_eq!(info.server_info.as_ref().unwrap().name, "ergon-mcp");

    let tools = client.list_tools(None).await.unwrap().tools;
    assert_eq!(tools.len(), 10);
    let write = tools.iter().find(|t| t.name == "write_setpoint").unwrap();
    let ann = write.annotations.as_ref().unwrap();
    assert_eq!(ann.read_only_hint, Some(false));
    assert_eq!(ann.destructive_hint, Some(true));
    assert!(write.input_schema.contains_key("properties"));
    let read = tools.iter().find(|t| t.name == "read_tags").unwrap();
    assert_eq!(
        read.annotations.as_ref().unwrap().read_only_hint,
        Some(true)
    );

    let perms = client
        .call_tool(CallToolRequestParams::new("my_permissions"))
        .await
        .unwrap();
    assert_eq!(perms.is_error, Some(false));
    assert_eq!(structured(&perms)["grants"].as_array().unwrap().len(), 5);

    let value = client
        .call_tool(
            CallToolRequestParams::new("read_tags").with_arguments(args(json!({
            "asset_path": "plant/line1/oven1", "tags": ["oven1_temp_pv", "oven1_temp_sp"]}))),
        )
        .await
        .unwrap();
    assert_eq!(structured(&value)["values"].as_array().unwrap().len(), 2);

    let write = client
        .call_tool(
            CallToolRequestParams::new("write_setpoint").with_arguments(args(json!({
            "asset_path": "plant/line1/oven1", "tag": "oven1_temp_sp", "value": 175.0,
            "rationale": "lower energy use on recipe A"}))),
        )
        .await
        .unwrap();
    assert_eq!(structured(&write)["status"], "executed");

    let sis = client
        .call_tool(
            CallToolRequestParams::new("read_tags").with_arguments(args(json!({
            "asset_path": "plant/line1/sis", "tags": ["sis_trip"]}))),
        )
        .await
        .unwrap();
    assert_eq!(sis.is_error, Some(true));
    assert_eq!(structured(&sis)["error_code"], "SAFETY_SYSTEM");

    client.cancel().await.unwrap();
    let _ = server_task.await;
    assert!(h.audit.verify_chain().unwrap());
}

#[tokio::test]
async fn ergon_mcp_binary_serves_the_demo_site_over_stdio() {
    let demo = demo_dir();
    let dir = std::env::temp_dir().join(format!("ergon-bin-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let audit = dir.join("audit.jsonl");
    let _ = std::fs::remove_file(&audit);

    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_ergon-mcp"))
        .args(["--site", demo.join("site.json").to_str().unwrap()])
        .args([
            "--permissions",
            demo.join("permissions.json").to_str().unwrap(),
        ])
        .args([
            "--principals",
            demo.join("principals.json").to_str().unwrap(),
        ])
        .args(["--audit-log", audit.to_str().unwrap(), "--simulate"])
        .env("ERGON_MCP_TOKEN", "demo-agent-token-not-a-secret")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let stdin = child.stdin.take().unwrap();
    let client = ().serve((stdout, stdin)).await.unwrap();

    let write = client
        .call_tool(
            CallToolRequestParams::new("write_setpoint").with_arguments(args(json!({
            "asset_path": "plant/line1/oven1", "tag": "oven1_temp_sp", "value": 180.0,
            "rationale": "demo"}))),
        )
        .await
        .unwrap();
    assert_eq!(structured(&write)["status"], "executed", "{write:?}");

    let denied = client
        .call_tool(
            CallToolRequestParams::new("apply_engineering_change").with_arguments(args(json!({
            "asset_path": "plant/line1/oven1", "kind": "firmware",
            "artifact_sha256": "ef".repeat(32), "description": "update"}))),
        )
        .await
        .unwrap();
    assert_eq!(structured(&denied)["error_code"], "PERMISSION_DENIED");

    client.cancel().await.unwrap();
    let _ = child.kill().await;

    // Every call reached the persistent, verifiable audit log.
    let ledger = sensifai_gateway::JsonlAuditLedger::open(&audit).unwrap();
    use sensifai_application::AuditPort;
    let records = ledger.records().unwrap();
    assert!(records.len() >= 3, "{records:?}");
    let _ = std::fs::remove_dir_all(&dir);
}
