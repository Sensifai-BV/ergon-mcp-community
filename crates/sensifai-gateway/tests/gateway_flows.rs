//! Behaviour of the gateway core: permissions, safety, approvals, kill switch, audit.

mod support;

use serde_json::json;

use sensifai_application::{ActuationCommand, AuditPort, InMemoryAuditLedger};
use sensifai_domain::{AuditOutcome, PermissionSet, TagId};
use sensifai_gateway::ActionState;
use support::*;

fn tag(s: &str) -> TagId {
    TagId::new(s).unwrap()
}

fn outcomes(audit: &InMemoryAuditLedger) -> Vec<AuditOutcome> {
    audit.records().unwrap().iter().map(|r| r.outcome).collect()
}

#[tokio::test]
async fn reads_work_and_return_quality_and_only_requested_tags() {
    let h = Harness::new(demo_permissions());
    let agent = h.login(AGENT_TOKEN).await;
    let out = h
        .gateway
        .call_tool(
            &agent,
            "read_tags",
            Some(json!({"asset_path": "plant/line1/oven1", "tags": ["oven1_temp_pv"]})),
        )
        .await
        .unwrap();
    let values = out["values"].as_array().unwrap();
    assert_eq!(values.len(), 1);
    assert_eq!(values[0]["tag"], "oven1_temp_pv");
    assert_eq!(values[0]["quality"], "Good");
    assert!(h.audit.verify_chain().unwrap());
}

#[tokio::test]
async fn safety_systems_are_never_reachable_and_are_hidden_from_listings() {
    let everything = permissions_with(json!([
        grant("op-all", "Operate", "plant", "Autonomous"),
        { "grant_id": "eng-all", "tier": "Engineer", "approval": "TwoPersonApproval", "limits": null,
          "scope": { "subjects": null, "tenant": "demo-tenant", "site": "demo-site", "asset_prefix": "plant",
                     "tags": null, "valid_from_ns": null, "valid_until_ns": null } }
    ]));
    let h = Harness::new(everything);
    let agent = h.login(AGENT_TOKEN).await;

    let read = h
        .gateway
        .call_tool(
            &agent,
            "read_tags",
            Some(json!({"asset_path": "plant/line1/sis", "tags": ["sis_trip"]})),
        )
        .await;
    assert_eq!(read.unwrap_err().code, "SAFETY_SYSTEM");
    let below = h.gateway.call_tool(&agent, "operate_equipment", Some(json!({
        "asset_path": "plant/line1/sis/valve", "operation": {"command": "stop"}, "rationale": "test"}))).await;
    assert_eq!(below.unwrap_err().code, "SAFETY_SYSTEM");

    let list = h
        .gateway
        .call_tool(&agent, "list_assets", None)
        .await
        .unwrap();
    let paths: Vec<_> = list["assets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["path"].as_str().unwrap().to_string())
        .collect();
    assert!(!paths.iter().any(|p| p.contains("sis")), "{paths:?}");
    assert!(h.plant.executed().is_empty());
    assert!(outcomes(&h.audit).contains(&AuditOutcome::DeniedSafetyInvariant));
}

#[tokio::test]
async fn without_a_write_grant_writes_are_denied_and_audited() {
    let h = Harness::new(demo_permissions());
    let agent = h.login(AGENT_TOKEN).await;
    let err = h
        .gateway
        .call_tool(&agent, "operate_equipment", Some(json!({
            "asset_path": "plant/line1/conveyor1", "operation": {"command": "start"}, "rationale": "x"})))
        .await;
    // Operate is granted only with human approval in the demo, so it queues rather than runs.
    assert_eq!(err.unwrap()["status"], "pending_approval");

    let err = h
        .gateway
        .call_tool(
            &agent,
            "apply_engineering_change",
            Some(json!({
            "asset_path": "plant/line1/oven1", "kind": "plc_logic",
            "artifact_sha256": "ab".repeat(32), "description": "new recipe"})),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, "PERMISSION_DENIED");
    assert!(err.message.contains("Engineer"));
    assert!(h.plant.executed().is_empty());
    assert!(outcomes(&h.audit).contains(&AuditOutcome::DeniedPermission));
}

#[tokio::test]
async fn bounded_write_runs_within_limits_and_is_refused_outside_them() {
    let h = Harness::new(demo_permissions());
    let agent = h.login(AGENT_TOKEN).await;
    let ok = h
        .gateway
        .call_tool(&agent, "write_setpoint", Some(json!({
            "asset_path": "plant/line1/oven1", "tag": "oven1_temp_sp", "value": 190.0, "rationale": "recipe B"})))
        .await
        .unwrap();
    assert_eq!(ok["status"], "executed", "{ok}");
    assert!(
        ok["action"]["detail"]
            .as_str()
            .unwrap()
            .contains("post-check: verified")
    );
    assert_eq!(h.plant.value(&tag("oven1_temp_sp")), Some(190.0));

    let too_hot = h
        .gateway
        .call_tool(&agent, "write_setpoint", Some(json!({
            "asset_path": "plant/line1/oven1", "tag": "oven1_temp_sp", "value": 260.0, "rationale": "x"})))
        .await
        .unwrap_err();
    assert_eq!(too_hot.code, "OUTSIDE_ENGINEERING_LIMITS");
    assert_eq!(h.plant.value(&tag("oven1_temp_sp")), Some(190.0));
    assert_eq!(h.plant.executed().len(), 1);
}

#[tokio::test]
async fn read_only_tags_cannot_be_written_whatever_the_grant() {
    let h = Harness::new(permissions_with(json!([
        { "grant_id": "bw-conv", "tier": "BoundedWrite", "approval": "Autonomous",
          "limits": {"min": 0.0, "max": 100.0, "max_step": null},
          "scope": { "subjects": null, "tenant": "demo-tenant", "site": "demo-site", "asset_prefix": "plant",
                     "tags": null, "valid_from_ns": null, "valid_until_ns": null } }
    ])));
    let agent = h.login(AGENT_TOKEN).await;
    let err = h
        .gateway
        .call_tool(&agent, "write_setpoint", Some(json!({
            "asset_path": "plant/line1/conveyor1", "tag": "conv1_speed", "value": 20.0, "rationale": "x"})))
        .await
        .unwrap_err();
    assert_eq!(err.code, "NOT_WRITABLE");
    assert!(h.plant.executed().is_empty());
}

#[tokio::test]
async fn human_approval_flow_requires_a_different_person_with_the_approver_role() {
    let h = Harness::new(demo_permissions());
    let agent = h.login(AGENT_TOKEN).await;
    let alice = h.login(APPROVER_A).await;
    let out = h
        .gateway
        .call_tool(&agent, "operate_equipment", Some(json!({
            "asset_path": "plant/line1/conveyor1", "operation": {"command": "start"}, "rationale": "restart after jam"})))
        .await
        .unwrap();
    let id = out["action"]["action_id"].as_str().unwrap().to_string();
    assert!(h.plant.executed().is_empty());

    // The agent has no approver role and cannot approve its own action.
    assert_eq!(
        h.gateway.approve(&agent, &id).await.unwrap_err().code,
        "FORBIDDEN"
    );
    assert_eq!(h.gateway.pending_actions(&alice).unwrap().len(), 1);

    let done = h.gateway.approve(&alice, &id).await.unwrap();
    assert_eq!(done.state, ActionState::Executed);
    assert_eq!(done.approved_by, vec!["alice".to_string()]);
    let executed = h.plant.executed();
    assert_eq!(executed.len(), 1);
    assert!(matches!(executed[0].command, ActuationCommand::Operate(_)));

    let status = h
        .gateway
        .call_tool(&agent, "get_action_status", Some(json!({"action_id": id})))
        .await
        .unwrap();
    assert_eq!(status["state"], "executed");
    assert!(h.audit.verify_chain().unwrap());
}

#[tokio::test]
async fn engineering_changes_need_two_distinct_approvers() {
    let h = Harness::new(permissions_with(json!([
        { "grant_id": "eng-oven", "tier": "Engineer", "approval": "TwoPersonApproval", "limits": null,
          "scope": { "subjects": null, "tenant": "demo-tenant", "site": "demo-site", "asset_prefix": "plant/line1/oven1",
                     "tags": null, "valid_from_ns": null, "valid_until_ns": null } }
    ])));
    let agent = h.login(AGENT_TOKEN).await;
    let (alice, bob) = (h.login(APPROVER_A).await, h.login(APPROVER_B).await);
    let out = h
        .gateway
        .call_tool(
            &agent,
            "apply_engineering_change",
            Some(json!({
            "asset_path": "plant/line1/oven1", "kind": "configuration",
            "artifact_sha256": "cd".repeat(32), "description": "PID retune"})),
        )
        .await
        .unwrap();
    let id = out["action"]["action_id"].as_str().unwrap().to_string();
    assert_eq!(out["action"]["approvals_required"], 2);

    let first = h.gateway.approve(&alice, &id).await.unwrap();
    assert_eq!(first.state, ActionState::PendingApproval);
    assert_eq!(
        h.gateway.approve(&alice, &id).await.unwrap_err().code,
        "FORBIDDEN"
    );
    assert!(h.plant.executed().is_empty());

    let second = h.gateway.approve(&bob, &id).await.unwrap();
    assert_eq!(second.state, ActionState::Executed);
    assert_eq!(
        h.plant.executed()[0].approved_by,
        vec!["alice".to_string(), "bob".to_string()]
    );
}

#[tokio::test]
async fn kill_switch_blocks_writes_and_pending_actions_but_not_reads() {
    let h = Harness::new(demo_permissions());
    let agent = h.login(AGENT_TOKEN).await;
    let alice = h.login(APPROVER_A).await;
    let carol = h.login(ADMIN).await;
    let pending = h
        .gateway
        .call_tool(&agent, "operate_equipment", Some(json!({
            "asset_path": "plant/line1/conveyor1", "operation": {"command": "stop"}, "rationale": "x"})))
        .await
        .unwrap();
    let id = pending["action"]["action_id"].as_str().unwrap().to_string();

    h.gateway.set_kill_switch(&alice, true).unwrap();
    let w = h.gateway.call_tool(&agent, "write_setpoint", Some(json!({
        "asset_path": "plant/line1/oven1", "tag": "oven1_temp_sp", "value": 185.0, "rationale": "x"}))).await;
    assert_eq!(w.unwrap_err().code, "KILL_SWITCH_ENGAGED");
    assert!(
        h.gateway
            .call_tool(
                &agent,
                "read_tags",
                Some(json!({
        "asset_path": "plant/line1/oven1", "tags": ["oven1_temp_pv"]}))
            )
            .await
            .is_ok()
    );

    // Approving after the kill switch: the execution-time re-check denies it.
    let v = h.gateway.approve(&alice, &id).await.unwrap();
    assert_eq!(v.state, ActionState::Denied);
    assert!(h.plant.executed().is_empty());

    // Only an admin may release it.
    assert_eq!(
        h.gateway.set_kill_switch(&alice, false).unwrap_err().code,
        "FORBIDDEN"
    );
    h.gateway.set_kill_switch(&carol, false).unwrap();
    assert!(outcomes(&h.audit).contains(&AuditOutcome::AdminChange));
}

#[tokio::test]
async fn revoking_a_grant_while_an_action_waits_denies_it_at_execution() {
    let h = Harness::new(demo_permissions());
    let agent = h.login(AGENT_TOKEN).await;
    let alice = h.login(APPROVER_A).await;
    let carol = h.login(ADMIN).await;
    let out = h
        .gateway
        .call_tool(&agent, "operate_equipment", Some(json!({
            "asset_path": "plant/line1/conveyor1", "operation": {"command": "reset"}, "rationale": "x"})))
        .await
        .unwrap();
    let id = out["action"]["action_id"].as_str().unwrap().to_string();

    let read_only = PermissionSet::read_only_default(
        h.gateway.model().tenant.clone(),
        h.gateway.model().site.clone(),
        sensifai_domain::AssetPath::parse("plant").unwrap(),
    )
    .unwrap();
    assert_eq!(
        h.gateway
            .replace_permissions(&alice, read_only.clone())
            .unwrap_err()
            .code,
        "FORBIDDEN"
    );
    h.gateway.replace_permissions(&carol, read_only).unwrap();

    let v = h.gateway.approve(&alice, &id).await.unwrap();
    assert_eq!(v.state, ActionState::Denied);
    assert!(h.plant.executed().is_empty());
}

#[tokio::test]
async fn pending_actions_expire() {
    let h = Harness::new(demo_permissions());
    let agent = h.login(AGENT_TOKEN).await;
    let alice = h.login(APPROVER_A).await;
    let out = h
        .gateway
        .call_tool(&agent, "operate_equipment", Some(json!({
            "asset_path": "plant/line1/conveyor1", "operation": {"command": "start"}, "rationale": "x"})))
        .await
        .unwrap();
    let id = out["action"]["action_id"].as_str().unwrap().to_string();
    h.clock.advance_secs(16 * 60);
    assert_eq!(
        h.gateway.approve(&alice, &id).await.unwrap_err().code,
        "INVALID_STATE"
    );
    let status = h
        .gateway
        .call_tool(&agent, "get_action_status", Some(json!({"action_id": id})))
        .await
        .unwrap();
    assert_eq!(status["state"], "expired");
    assert!(outcomes(&h.audit).contains(&AuditOutcome::ApprovalExpired));
}

#[tokio::test]
async fn connector_outage_is_reported_as_bad_comm_not_zero() {
    let h = Harness::new(demo_permissions());
    let agent = h.login(AGENT_TOKEN).await;
    h.plant
        .offline
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let out = h
        .gateway
        .call_tool(
            &agent,
            "read_tags",
            Some(json!({"asset_path": "plant/line1/oven1", "tags": ["oven1_temp_pv"]})),
        )
        .await
        .unwrap();
    assert_eq!(out["values"][0]["quality"], "BadComm");
    assert!(out["values"][0]["value"].is_null());
    assert!(outcomes(&h.audit).contains(&AuditOutcome::UpstreamBadComm));

    // With the current value unknown, a step-limited write is refused.
    let w = h.gateway.call_tool(&agent, "write_setpoint", Some(json!({
        "asset_path": "plant/line1/oven1", "tag": "oven1_temp_sp", "value": 185.0, "rationale": "x"}))).await;
    assert_eq!(w.unwrap_err().code, "OUTSIDE_ENGINEERING_LIMITS");
    assert!(h.plant.executed().is_empty());
}

#[tokio::test]
async fn bad_credentials_and_bad_arguments_fail_closed() {
    let h = Harness::new(demo_permissions());
    assert_eq!(
        h.gateway.authenticate("nope").await.unwrap_err().code,
        "UNAUTHENTICATED"
    );
    assert_eq!(outcomes(&h.audit), vec![AuditOutcome::DeniedAuth]);

    let agent = h.login(AGENT_TOKEN).await;
    let unknown_field = h
        .gateway
        .call_tool(
            &agent,
            "read_tags",
            Some(json!({
        "asset_path": "plant/line1/oven1", "tags": ["oven1_temp_pv"], "targets_sis_zone": false})),
        )
        .await;
    assert_eq!(unknown_field.unwrap_err().code, "INVALID_ARGUMENT");
    let traversal = h
        .gateway
        .call_tool(
            &agent,
            "read_tags",
            Some(json!({
        "asset_path": "plant/../etc", "tags": ["x"]})),
        )
        .await;
    assert_eq!(traversal.unwrap_err().code, "INVALID_ARGUMENT");
    let other_tag = h
        .gateway
        .call_tool(
            &agent,
            "read_tags",
            Some(json!({
        "asset_path": "plant/line1/oven1", "tags": ["sis_trip"]})),
        )
        .await;
    assert_eq!(other_tag.unwrap_err().code, "UNKNOWN_TAG");
    assert_eq!(
        h.gateway
            .call_tool(&agent, "delete_everything", None)
            .await
            .unwrap_err()
            .code,
        "UNKNOWN_TOOL"
    );
}

#[tokio::test]
async fn jsonl_audit_ledger_persists_and_detects_tampering() {
    use sensifai_gateway::JsonlAuditLedger;
    let dir = std::env::temp_dir().join(format!("ergon-audit-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("audit.jsonl");
    let _ = std::fs::remove_file(&path);

    let h = Harness::new(demo_permissions());
    let agent = h.login(AGENT_TOKEN).await;
    h.gateway
        .call_tool(&agent, "my_permissions", None)
        .await
        .unwrap();
    let ledger = JsonlAuditLedger::open(&path).unwrap();
    for r in h.audit.records().unwrap() {
        ledger.append(r).unwrap();
    }
    drop(ledger);
    assert_eq!(
        JsonlAuditLedger::open(&path)
            .unwrap()
            .records()
            .unwrap()
            .len(),
        1
    );

    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, text.replace("grants listed", "grants hidden")).unwrap();
    assert!(JsonlAuditLedger::open(&path).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn widening_write_permissions_needs_a_second_admin_and_is_saved() {
    use sensifai_gateway::{FilePermissionStore, PermissionChangeOutcome};
    let dir = std::env::temp_dir().join(format!("ergon-perm-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("permissions.json");

    let base = Harness::new(demo_permissions());
    let h = Harness {
        gateway: std::sync::Arc::new(
            std::sync::Arc::try_unwrap(base.gateway)
                .ok()
                .unwrap()
                .with_permission_store(std::sync::Arc::new(FilePermissionStore {
                    path: file.clone(),
                })),
        ),
        ..base
    };
    let carol = h.login(ADMIN).await;
    let dave = h.login(ADMIN_2).await;
    let agent = h.login(AGENT_TOKEN).await;

    let wider = permissions_with(json!([grant("op-all", "Operate", "plant", "Autonomous")]));
    let outcome = h
        .gateway
        .replace_permissions_with_summary(&carol, wider, "operate everywhere")
        .unwrap();
    let PermissionChangeOutcome::PendingSecondAdmin { change } = outcome else {
        panic!("widening must wait for a second admin");
    };
    assert_eq!(
        change.added_or_widened_write_grants,
        vec!["op-all".to_string()]
    );
    assert!(!file.exists(), "nothing saved before confirmation");
    assert_eq!(
        h.gateway
            .approve_permission_change(&carol, &change.change_id)
            .unwrap_err()
            .code,
        "FORBIDDEN"
    );
    h.gateway
        .approve_permission_change(&dave, &change.change_id)
        .unwrap();
    let saved: PermissionSet =
        serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
    assert!(saved.grants().iter().any(|g| g.grant_id == "op-all"));
    let ran = h
        .gateway
        .call_tool(
            &agent,
            "operate_equipment",
            Some(json!({
        "asset_path": "plant/line1/oven1", "operation": {"command": "stop"}, "rationale": "x"})),
        )
        .await
        .unwrap();
    assert_eq!(ran["status"], "executed");

    // Narrowing applies at once, and the kill switch is saved too.
    let narrower = demo_permissions();
    assert!(matches!(
        h.gateway.replace_permissions(&carol, narrower).unwrap(),
        PermissionChangeOutcome::Applied { .. }
    ));
    h.gateway.set_kill_switch(&carol, true).unwrap();
    let saved: PermissionSet =
        serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
    assert!(saved.write_kill_switch);
    assert!(!saved.grants().iter().any(|g| g.grant_id == "op-all"));
    let _ = std::fs::remove_dir_all(&dir);
}
