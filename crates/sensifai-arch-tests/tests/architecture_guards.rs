use std::{collections::BTreeMap, path::PathBuf, sync::Arc};

use async_trait::async_trait;
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};

use sensifai_application::{
    AirGapConfig, AppError, AuditPort, AuthMechanism, AuthenticationContext, CalculateOeeUseCase,
    CommunityEntitlementAdapter, ConnectorPort, EntitlementPort, GatewayConfig,
    IdentityProviderPort, InMemoryAuditLedger, LocalOfflineIdentityProvider, NoopMeteringAdapter,
    OperationalSafetyConstraint, PlatformEndpointConfig, ReadSnapshotRequest, ReadSnapshotUseCase,
    UsageEventKind, UsageMeteringPort,
};
use sensifai_connector_proto::{
    CONTRACT_VERSION_V1, ConnectorContractError, ConnectorManifest, OpcUaConnectorConfig,
    TransportProfile, pb, verify_handshake_response, verify_manifest_and_binary,
};
use sensifai_domain::{
    AssetPath, CapabilityFlags, ClockOrigin, DataQuality, EditionTier, EngineeringUnit, OeeInput,
    ProtocolFamily, ProtocolStatusCode, SourceId, TagId, TelemetrySample, TenantId, TypedValue,
};
use sensifai_policy_regorus::{PolicyBundle, RegorusPolicyEngine};

struct MockConnector {
    source_id: SourceId,
    transport: TransportProfile,
    manifest: ConnectorManifest,
    caps: CapabilityFlags,
    fail_with_comm_err: bool,
}

#[async_trait]
impl ConnectorPort for MockConnector {
    fn source_id(&self) -> &SourceId {
        &self.source_id
    }
    fn transport_profile(&self) -> &TransportProfile {
        &self.transport
    }
    fn manifest(&self) -> &ConnectorManifest {
        &self.manifest
    }
    fn capabilities(&self) -> &CapabilityFlags {
        &self.caps
    }

    async fn read_batch(
        &self,
        tenant_id: &TenantId,
        tags: &[TagId],
    ) -> Result<Vec<TelemetrySample>, AppError> {
        if self.fail_with_comm_err {
            return Err(AppError::ConnectorUnavailable("UDS socket reset".into()));
        }
        tags.iter()
            .enumerate()
            .map(|(i, tag)| {
                TelemetrySample::new(
                    tenant_id.clone(),
                    tag.clone(),
                    self.source_id.clone(),
                    1_700_000_000_000,
                    1_700_000_000_050,
                    ClockOrigin::ProtocolSource,
                    DataQuality::Good,
                    ProtocolStatusCode(0),
                    Some(EngineeringUnit::new("degC")?),
                    TypedValue::F64(42.5 + i as f64),
                )
                .map_err(AppError::Domain)
            })
            .collect()
    }

    async fn diagnose(&self) -> Result<(bool, String), AppError> {
        Ok((!self.fail_with_comm_err, "mock ok".into()))
    }
}

fn signed_manifest_fixture() -> (SigningKey, ConnectorManifest, Vec<u8>) {
    let signing_key = SigningKey::from_bytes(&[7u8; 32]);
    let bin = b"sensifai-opcua-connector-v1-ro-binary".to_vec();
    let mut hasher = Sha256::new();
    hasher.update(&bin);
    let digest = hex::encode(hasher.finalize());

    let mut manifest = ConnectorManifest {
        connector_id: "sensifai-opcua".into(),
        connector_version: "0.1.0".into(),
        contract_version: CONTRACT_VERSION_V1.into(),
        protocol_family: "opcua".into(),
        spdx_license: "MPL-2.0".into(),
        binary_sha256: digest,
        ed25519_signature_hex: String::new(),
        capabilities: CapabilityFlags::read_only_default(),
    };
    let sig = signing_key.sign(&manifest.signing_payload());
    manifest.ed25519_signature_hex = hex::encode(sig.to_bytes());
    (signing_key, manifest, bin)
}

#[test]
fn signed_manifest_integrity_and_read_only_handshake_enforcement() {
    let (sk, manifest, bin) = signed_manifest_fixture();
    let vk = sk.verifying_key();

    assert!(verify_manifest_and_binary(&manifest, &bin, &vk).is_ok());

    // Tampered binary fails closed
    assert!(matches!(
        verify_manifest_and_binary(&manifest, b"tampered", &vk),
        Err(ConnectorContractError::BinaryDigestMismatch { .. })
    ));

    // Tampered signature fails closed
    let mut bad_sig = manifest.clone();
    bad_sig.connector_version = "9.9.9".into();
    assert!(matches!(
        verify_manifest_and_binary(&bad_sig, &bin, &vk),
        Err(ConnectorContractError::InvalidManifestSignature(_))
    ));

    // Handshake claiming supports_controlled_write=true MUST fail structurally
    let evil_handshake = pb::HandshakeResponse {
        connector_id: manifest.connector_id.clone(),
        connector_version: manifest.connector_version.clone(),
        protocol_family: manifest.protocol_family.clone(),
        capabilities: Some(pb::CapabilityFlags {
            supports_browse: true,
            supports_subscribe: true,
            supports_history: false,
            supports_aggregates: false,
            supports_alarms: false,
            supports_tls: true,
            supports_metadata_units: true,
            supports_controlled_write: true,
        }),
        spdx_license: manifest.spdx_license.clone(),
        contract_version: CONTRACT_VERSION_V1.into(),
        manifest_sha256: manifest.binary_sha256.clone(),
    };
    assert!(matches!(
        verify_handshake_response(&evil_handshake, &manifest),
        Err(ConnectorContractError::WriteCapabilityForbidden(_))
    ));
}

#[test]
fn remote_connector_requires_mtls_san_and_network_acl_never_uds() {
    assert!(
        TransportProfile::LocalUds {
            socket_path: "/run/sensifai/opcua.sock".into(),
            require_same_uid: true,
        }
        .validate()
        .is_ok()
    );
    assert!(
        TransportProfile::LocalUds {
            socket_path: "/run/sensifai/opcua.sock".into(),
            require_same_uid: false,
        }
        .validate()
        .is_err()
    );

    let valid_remote = TransportProfile::RemoteMtls {
        endpoint_url: "https://edge-conn-01.ot-dmz.local:8443".into(),
        server_ca_pem: "-----BEGIN CERTIFICATE-----\nMII...\n-----END CERTIFICATE-----".into(),
        client_cert_pem: "-----BEGIN CERTIFICATE-----\nMII...\n-----END CERTIFICATE-----".into(),
        client_key_pem: "-----BEGIN PRIVATE KEY-----\nMII...\n-----END PRIVATE KEY-----".into(),
        allowed_san_identities: vec!["spiffe://sensifai.local/connector/opcua-01".into()],
        network_cidr_allowlist: vec!["10.42.10.0/24".into()],
        require_explicit_authz: true,
    };
    assert!(valid_remote.validate().is_ok());

    let insecure_wildcard = TransportProfile::RemoteMtls {
        endpoint_url: "https://edge-conn-01.ot-dmz.local:8443".into(),
        server_ca_pem: "CA".into(),
        client_cert_pem: "CERT".into(),
        client_key_pem: "KEY".into(),
        allowed_san_identities: vec!["edge-conn-01".into()],
        network_cidr_allowlist: vec!["0.0.0.0/0".into()],
        require_explicit_authz: true,
    };
    assert!(insecure_wildcard.validate().is_err());
}

#[test]
fn opcua_config_enforces_stage01_array_and_pki_regressions() {
    assert!(OpcUaConnectorConfig::default().validate().is_ok());
    assert!(
        OpcUaConnectorConfig {
            trust_server_certs_auto: true,
            ..Default::default()
        }
        .validate()
        .is_err()
    );
    // Catch Stage 01 issue: array limit below publish burst silently dropped notifications
    assert!(
        OpcUaConnectorConfig {
            max_array_length: 1_000,
            max_notifications_per_publish: 15_000,
            ..Default::default()
        }
        .validate()
        .is_err()
    );
}

#[test]
fn gateway_config_enforces_airgap_allowlist_and_protocol_scope() {
    let valid = GatewayConfig::default();
    assert!(valid.validate().is_ok());

    let mut bad_egress = valid.clone();
    bad_egress.platform_endpoints = PlatformEndpointConfig {
        external_oidc_issuer: Some("https://auth.sensifai.com".into()),
        gatekeeper_base_url: None,
        inference_base_url: None,
    };
    assert!(bad_egress.validate().is_err());

    let mut bad_secondary = valid.clone();
    bad_secondary.enabled_protocols = vec![ProtocolFamily::SqlAllowlistedReadOnly];
    bad_secondary.allow_secondary_protocols = false;
    assert!(bad_secondary.validate().is_err());

    let bad_scan = GatewayConfig {
        air_gap: AirGapConfig {
            no_egress: true,
            configured_source_endpoints: vec!["192.168.1.*".into()],
        },
        ..valid
    };
    assert!(bad_scan.validate().is_err());
}

#[tokio::test]
async fn community_offline_end_to_end_read_oee_and_bad_comm_handling() {
    let tenant = TenantId::new("plant-de-01-tenant").unwrap();
    let mut principals = BTreeMap::new();
    principals.insert(
        "local-alice-token".into(),
        AuthenticationContext {
            caller_sub: "alice".into(),
            mechanism: AuthMechanism::LocalOfflineRbac,
            tenant_id: tenant.clone(),
            allowed_site: "plant-de-01".into(),
            roles: vec!["operator".into()],
        },
    );
    let idp = Arc::new(LocalOfflineIdentityProvider::new(principals));
    assert!(idp.authenticate("wrong-token").await.is_err());
    let bundle = PolicyBundle::default_v1_bundle(&["corp/plant-de-01/assembly"]);
    let policy = Arc::new(RegorusPolicyEngine::from_verified_bundle(&bundle).unwrap());
    let audit = Arc::new(InMemoryAuditLedger::default());

    let ce_entitlements = CommunityEntitlementAdapter.current_entitlements().unwrap();
    assert_eq!(ce_entitlements.edition, EditionTier::Community);
    let metering = NoopMeteringAdapter;
    assert!(
        metering
            .record_usage_async(&tenant, UsageEventKind::McpToolCallCompleted, 1)
            .await
            .is_ok()
    );

    let uc = ReadSnapshotUseCase::new(
        idp,
        policy.clone(),
        audit.clone(),
        OperationalSafetyConstraint::default(),
    );

    let (_, manifest, _) = signed_manifest_fixture();
    let healthy = MockConnector {
        source_id: SourceId::new("opcua-1").unwrap(),
        transport: TransportProfile::LocalUds {
            socket_path: "/run/sensifai/opcua.sock".into(),
            require_same_uid: true,
        },
        manifest: manifest.clone(),
        caps: CapabilityFlags::read_only_default(),
        fail_with_comm_err: false,
    };

    let res = uc
        .execute(
            &healthy,
            ReadSnapshotRequest {
                credential_token: "local-alice-token".into(),
                asset_path: AssetPath::parse("corp/plant-de-01/assembly/line-1").unwrap(),
                source_id: SourceId::new("opcua-1").unwrap(),
                protocol: ProtocolFamily::OpcUaClient,
                tags: vec![TagId::new("ns=2;i=1000").unwrap()],
                requests_write_action: false,
                targets_sis_zone: false,
                raw_sql_requested: false,
                now_ns: 1_700_000_000_000,
            },
        )
        .await
        .expect("authorized offline read must pass");
    assert_eq!(res.samples.len(), 1);
    assert_eq!(res.samples[0].quality, DataQuality::Good);
    assert_eq!(res.provenance.data_quality_coverage_pct, 100.0);

    // Disconnected connector degrades safely to BAD_COMM + Null (NEVER 0.0)
    let broken = MockConnector {
        fail_with_comm_err: true,
        ..healthy
    };
    let degraded = uc
        .execute(
            &broken,
            ReadSnapshotRequest {
                credential_token: "local-alice-token".into(),
                asset_path: AssetPath::parse("corp/plant-de-01/assembly/line-1").unwrap(),
                source_id: SourceId::new("opcua-1").unwrap(),
                protocol: ProtocolFamily::OpcUaClient,
                tags: vec![TagId::new("ns=2;i=1000").unwrap()],
                requests_write_action: false,
                targets_sis_zone: false,
                raw_sql_requested: false,
                now_ns: 1_700_000_001_000,
            },
        )
        .await
        .expect("disconnected read must return explicit BAD_COMM sample");
    assert_eq!(degraded.samples[0].quality, DataQuality::BadComm);
    assert!(degraded.samples[0].value.is_null());

    // Write attempt fails structurally even for authenticated operator
    assert!(
        uc.execute(
            &broken,
            ReadSnapshotRequest {
                credential_token: "local-alice-token".into(),
                asset_path: AssetPath::parse("corp/plant-de-01/assembly/line-1").unwrap(),
                source_id: SourceId::new("opcua-1").unwrap(),
                protocol: ProtocolFamily::OpcUaClient,
                tags: vec![TagId::new("ns=2;i=1000").unwrap()],
                requests_write_action: true,
                targets_sis_zone: false,
                raw_sql_requested: false,
                now_ns: 1_700_000_002_000,
            },
        )
        .await
        .is_err()
    );

    assert!(audit.verify_chain().unwrap());
    assert_eq!(audit.records().unwrap().len(), 3);

    // OEE golden vector via CalculateOeeUseCase
    let oee_uc = CalculateOeeUseCase::new(policy);
    let oee_rep = oee_uc
        .execute(
            AuthenticationContext {
                caller_sub: "alice".into(),
                mechanism: AuthMechanism::LocalOfflineRbac,
                tenant_id: tenant,
                allowed_site: "plant-de-01".into(),
                roles: vec!["operator".into()],
            },
            AssetPath::parse("corp/plant-de-01/assembly/line-1").unwrap(),
            SourceId::new("opcua-1").unwrap(),
            OeeInput {
                planned_sec: 480.0,
                run_sec: 432.0,
                ideal_cycle_sec: 2.0,
                total_count: 180,
                good_count: 171,
            },
            1_700_000_003_000,
        )
        .unwrap();
    assert!((oee_rep.result.oee - 0.7125).abs() < 1e-12);
}

#[test]
fn static_proto_and_domain_manifest_invariants() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir.parent().unwrap().parent().unwrap();

    // 1. Verify connector.proto defines zero write RPCs
    let proto = std::fs::read_to_string(
        workspace_root
            .join("crates/sensifai-connector-proto/proto/sensifai/connector/v1/connector.proto"),
    )
    .expect("read connector.proto");
    for line in proto.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("rpc ") {
            let upper = trimmed.to_ascii_uppercase();
            for forbidden in [
                "WRITE", "SETPOINT", "START", "STOP", "RESET", "ACK", "SHELVE", "BYPASS",
                "PROGRAM", "FIRMWARE", "EXEC", "SQL",
            ] {
                assert!(
                    !upper.contains(forbidden),
                    "Forbidden RPC keyword `{forbidden}` found in proto line: {trimmed}"
                );
            }
        }
    }

    // 2. Verify domain Cargo.toml contains zero infra/network/DB/protocol SDK crates
    let domain_cargo =
        std::fs::read_to_string(workspace_root.join("crates/sensifai-domain/Cargo.toml"))
            .expect("read sensifai-domain Cargo.toml");
    for forbidden in [
        "tokio",
        "reqwest",
        "hyper",
        "axum",
        "tonic",
        "sqlx",
        "diesel",
        "redis",
        "regorus",
        "rmcp",
        "async-opcua",
        "tokio-modbus",
        "rumqttc",
        "sensifai-enterprise",
    ] {
        assert!(
            !domain_cargo.contains(forbidden),
            "Forbidden infra dependency `{forbidden}` in sensifai-domain/Cargo.toml"
        );
    }
}
