use sensifai_application::{
    AuthMechanism, AuthenticationContext, AuthorizationQuery, OperationalSafetyConstraint,
    PolicyPort, RequestedOperation,
};
use sensifai_domain::{
    AssetPath, CapabilityFlags, ProtocolFamily, SourceId, TenantId, ToolRiskTier,
};
use sensifai_policy_regorus::{PolicyBundle, RegorusPolicyEngine};

fn sample_auth(roles: &[&str]) -> AuthenticationContext {
    AuthenticationContext {
        caller_sub: "eng-alice".to_string(),
        mechanism: AuthMechanism::LocalOfflineRbac,
        tenant_id: TenantId::new("tenant-de-01").unwrap(),
        allowed_site: "plant-de-01".to_string(),
        roles: roles.iter().map(|s| s.to_string()).collect(),
    }
}

#[test]
fn golden_vectors_allow_authorized_asset_and_deny_unscoped_or_tampered_bundles() {
    let bundle = PolicyBundle::default_v1_bundle(&[
        "corp/plant-de-01/assembly",
        "corp/plant-de-01/packaging",
    ]);
    let engine = RegorusPolicyEngine::from_verified_bundle(&bundle).expect("bundle compiles");

    // 1. Authorized segment match
    let allow_q = AuthorizationQuery {
        auth: sample_auth(&["reliability_engineer"]),
        tool_name: "read_live_snapshot".into(),
        risk_tier: ToolRiskTier::R1ReadAggregate,
        asset_path: AssetPath::parse("corp/plant-de-01/assembly/line-3/welder-02").unwrap(),
        source_id: SourceId::new("opcua-line3").unwrap(),
        requested_tag_count: 25,
        read_only_mode: true,
    };
    let res = engine.authorize(&allow_q).unwrap();
    assert!(res.allowed);
    assert_eq!(res.effective_tag_limit, 100);

    // 2. Prefix confusion check: "corp/plant-de-01/assembly_secret/line" must NOT match "corp/plant-de-01/assembly"!
    let spoof_prefix = AuthorizationQuery {
        asset_path: AssetPath::parse("corp/plant-de-01/assembly_secret/line-1").unwrap(),
        ..allow_q.clone()
    };
    assert!(!engine.authorize(&spoof_prefix).unwrap().allowed);

    // 3. Cross-site attempt denied
    let cross_site = AuthorizationQuery {
        asset_path: AssetPath::parse("corp/plant-fr-02/assembly/line-1").unwrap(),
        ..allow_q.clone()
    };
    assert!(!engine.authorize(&cross_site).unwrap().allowed);

    // 4. Unprivileged role denied
    let no_role = AuthorizationQuery {
        auth: sample_auth(&["guest"]),
        ..allow_q.clone()
    };
    assert!(!engine.authorize(&no_role).unwrap().allowed);

    // 5. Tampered bundle SHA-256 fails closed at load time
    let mut tampered = bundle.clone();
    tampered.rego_source.push_str("\n# tampered");
    assert!(RegorusPolicyEngine::from_verified_bundle(&tampered).is_err());
}

#[test]
fn permissive_rego_bundle_cannot_grant_write_or_sis_or_raw_sql_capabilities() {
    // Even if an operator misconfigures a Rego rule that returns `allow := true` unconditionally,
    // `OperationalSafetyConstraint` structurally refuses writes, SIS endpoints, and arbitrary SQL.
    let permissive = PolicyBundle::new_signed(
        "v9.9.9-misconfigured",
        "bad.rego",
        "data.sensifai.authz.allow",
        "package sensifai.authz\nimport rego.v1\ndefault allow := true",
        "{}",
    );
    let engine = RegorusPolicyEngine::from_verified_bundle(&permissive).unwrap();
    let safety = OperationalSafetyConstraint::default();
    let caps = CapabilityFlags::read_only_default();

    let query = AuthorizationQuery {
        auth: sample_auth(&["ot_admin"]),
        tool_name: "read_live_snapshot".into(),
        risk_tier: ToolRiskTier::R1ReadAggregate,
        asset_path: AssetPath::parse("corp/plant-de-01/assembly/line-1").unwrap(),
        source_id: SourceId::new("sis-plc").unwrap(),
        requested_tag_count: 10,
        read_only_mode: true,
    };
    assert!(engine.authorize(&query).unwrap().allowed);

    // Attempt 1: Write action requested
    assert!(
        safety
            .verify(
                &RequestedOperation {
                    tool_name: "read_live_snapshot".into(),
                    risk_tier: ToolRiskTier::R1ReadAggregate,
                    protocol: ProtocolFamily::OpcUaClient,
                    source_id: SourceId::new("opcua-1").unwrap(),
                    tag_count: 1,
                    requests_write_action: true,
                    targets_sis_zone: false,
                    raw_sql_requested: false,
                },
                &caps
            )
            .is_err()
    );

    // Attempt 2: SIS target
    assert!(
        safety
            .verify(
                &RequestedOperation {
                    tool_name: "read_live_snapshot".into(),
                    risk_tier: ToolRiskTier::R1ReadAggregate,
                    protocol: ProtocolFamily::OpcUaClient,
                    source_id: SourceId::new("sis-plc").unwrap(),
                    tag_count: 1,
                    requests_write_action: false,
                    targets_sis_zone: true,
                    raw_sql_requested: false,
                },
                &caps
            )
            .is_err()
    );

    // Attempt 3: Arbitrary SQL
    assert!(
        safety
            .verify(
                &RequestedOperation {
                    tool_name: "read_live_snapshot".into(),
                    risk_tier: ToolRiskTier::R1ReadAggregate,
                    protocol: ProtocolFamily::ModbusTcpClient,
                    source_id: SourceId::new("mb-1").unwrap(),
                    tag_count: 1,
                    requests_write_action: false,
                    targets_sis_zone: false,
                    raw_sql_requested: true,
                },
                &caps
            )
            .is_err()
    );
}
