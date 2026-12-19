use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use semver::Version;
use sensifai_application::{
    AppError, AuthMechanism, AuthenticationContext, ConnectorPort, InMemoryAuditLedger,
    LocalOfflineIdentityProvider, OperationalSafetyConstraint, ReadSnapshotRequest,
    ReadSnapshotUseCase,
};
use sensifai_connector_proto::pb;
use sensifai_connector_proto::{
    AuthorizedConnectorPolicy, CONTRACT_VERSION_V1, MANIFEST_SCHEMA_V2, ManifestResourceLimits,
    PackageMetadata, RuntimeRequirements, SIGNING_ALGO_ED25519, SignedConnectorPackageManifest,
    SigningKeyTrustStore, SupervisorCapabilityPolicy, TrustedKeyState, TrustedSigningKey,
};
use sensifai_connector_runtime::{
    ApprovedOtEndpoint, BinaryVerifyOptions, ConnectorLaunchSpec, ConnectorState,
    ConnectorSupervisor, HardenedUdsClient, IsolationMode, RestartPolicy,
    SupervisedUdsConnectorAdapter,
};
use sensifai_domain::{
    AssetPath, CapabilityFlags, ClockOrigin, DataQuality, ProtocolFamily, SourceId, TagId,
    TenantId, TypedValue,
};
use sensifai_policy_regorus::{PolicyBundle, RegorusPolicyEngine};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

mod support;

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

async fn http_get_local(path: &str) -> Vec<u8> {
    let mut sock = TcpStream::connect("127.0.0.1:19100")
        .await
        .expect("connect to local sil-sim-ot audit/cert endpoint 127.0.0.1:19100");
    let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    sock.write_all(req.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    sock.read_to_end(&mut raw).await.unwrap();
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP response header boundary");
    raw[split + 4..].to_vec()
}

struct SignedPackageSpec<'a> {
    bin_path: &'a Path,
    staging_dir: &'a Path,
    staged_name: &'a str,
    connector_id: &'a str,
    connector_version: &'a str,
    protocol_family: &'a str,
    spdx_license: &'a str,
    caps: CapabilityFlags,
    key_id: &'a str,
    signing_key: &'a SigningKey,
}

fn prepare_signed_connector(
    spec: SignedPackageSpec<'_>,
) -> (PathBuf, SignedConnectorPackageManifest) {
    fs::create_dir_all(spec.staging_dir).unwrap();
    fs::set_permissions(spec.staging_dir, fs::Permissions::from_mode(0o700)).unwrap();

    let signed_bin = spec.staging_dir.join(spec.staged_name);
    fs::copy(spec.bin_path, &signed_bin).unwrap();
    fs::set_permissions(&signed_bin, fs::Permissions::from_mode(0o700)).unwrap();
    let sha = hex::encode(Sha256::digest(fs::read(&signed_bin).unwrap()));

    let now = now_unix();
    let mut manifest = SignedConnectorPackageManifest {
        manifest_schema_version: MANIFEST_SCHEMA_V2.into(),
        connector_id: spec.connector_id.into(),
        connector_version: spec.connector_version.into(),
        platform: std::env::consts::OS.into(),
        arch: std::env::consts::ARCH.into(),
        binary_sha256: sha,
        contract_version: CONTRACT_VERSION_V1.into(),
        gateway_compat_range: ">=0.1.0-alpha.1, <0.2.0".into(),
        key_id: spec.key_id.into(),
        signing_algorithm: SIGNING_ALGO_ED25519.into(),
        created_at_unix: now - 60,
        expires_at_unix: now + 3600,
        capabilities: spec.caps,
        resource_limits: ManifestResourceLimits {
            max_memory_mb: 256,
            max_cpu_percent: 100,
            max_pids: 48,
            max_open_files: 128,
            max_grpc_message_bytes: 1_048_576,
            startup_timeout_ms: 10_000,
            ..ManifestResourceLimits::default()
        },
        runtime_requirements: RuntimeRequirements::default(),
        package_metadata: PackageMetadata {
            protocol_family: spec.protocol_family.into(),
            spdx_license: spec.spdx_license.into(),
            publisher: "Sensifai".into(),
            build_timestamp_unix: now - 60,
        },
        ed25519_signature_hex: String::new(),
    };
    manifest.sign(spec.signing_key).unwrap();
    (signed_bin, manifest)
}

fn encode_pb_varint(mut v: u64, out: &mut Vec<u8>) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v > 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}

fn encode_spb_field_string(field_num: u64, s: &str, out: &mut Vec<u8>) {
    encode_pb_varint((field_num << 3) | 2, out);
    encode_pb_varint(s.len() as u64, out);
    out.extend_from_slice(s.as_bytes());
}

fn encode_spb_field_bytes(field_num: u64, bytes: &[u8], out: &mut Vec<u8>) {
    encode_pb_varint((field_num << 3) | 2, out);
    encode_pb_varint(bytes.len() as u64, out);
    out.extend_from_slice(bytes);
}

fn encode_spb_field_u64(field_num: u64, v: u64, out: &mut Vec<u8>) {
    encode_pb_varint(field_num << 3, out);
    encode_pb_varint(v, out);
}

fn encode_spb_field_f32(field_num: u64, v: f32, out: &mut Vec<u8>) {
    encode_pb_varint((field_num << 3) | 5, out);
    out.extend_from_slice(&v.to_le_bytes());
}

/// Minimal clean Sparkplug B protobuf builder for sandboxed E2E broker fixture.
fn build_spb_fixture_messages() -> Vec<(String, Vec<u8>)> {
    let mut bd_metric = Vec::new();
    encode_spb_field_string(1, "bdSeq", &mut bd_metric);
    encode_spb_field_u64(4, 8, &mut bd_metric);
    encode_spb_field_u64(11, 1, &mut bd_metric);

    let mut nbirth = Vec::new();
    encode_spb_field_u64(1, 1_700_000_000_000, &mut nbirth);
    encode_spb_field_bytes(2, &bd_metric, &mut nbirth);
    encode_spb_field_u64(3, 0, &mut nbirth);

    let mut unit_pv = Vec::new();
    encode_spb_field_u64(1, 12, &mut unit_pv);
    encode_spb_field_string(8, "degC", &mut unit_pv);

    let mut prop_set = Vec::new();
    encode_spb_field_string(1, "engUnit", &mut prop_set);
    encode_spb_field_bytes(2, &unit_pv, &mut prop_set);

    let mut db_metric = Vec::new();
    encode_spb_field_string(1, "Reactor_Temp", &mut db_metric);
    encode_spb_field_u64(2, 42, &mut db_metric);
    encode_spb_field_u64(3, 1_700_000_001_500, &mut db_metric);
    encode_spb_field_u64(4, 9, &mut db_metric);
    encode_spb_field_bytes(9, &prop_set, &mut db_metric);
    encode_spb_field_f32(12, 88.5, &mut db_metric);

    let mut dbirth = Vec::new();
    encode_spb_field_u64(1, 1_700_000_001_000, &mut dbirth);
    encode_spb_field_bytes(2, &db_metric, &mut dbirth);
    encode_spb_field_u64(3, 1, &mut dbirth);

    let mut dd_metric = Vec::new();
    encode_spb_field_u64(2, 42, &mut dd_metric);
    encode_spb_field_u64(3, 1_700_000_002_500, &mut dd_metric);
    encode_spb_field_u64(4, 9, &mut dd_metric);
    encode_spb_field_f32(12, 92.75, &mut dd_metric);

    let mut ddata = Vec::new();
    encode_spb_field_u64(1, 1_700_000_002_000, &mut ddata);
    encode_spb_field_bytes(2, &dd_metric, &mut ddata);
    encode_spb_field_u64(3, 2, &mut ddata);

    vec![
        ("spBv1.0/plant1/NBIRTH/edge01".into(), nbirth),
        ("spBv1.0/plant1/DBIRTH/edge01/boiler1".into(), dbirth),
        ("spBv1.0/plant1/DDATA/edge01/boiler1".into(), ddata),
    ]
}

fn mqtt_v5_publish_pkt(topic: &str, payload: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    let tb = topic.as_bytes();
    body.extend_from_slice(&(tb.len() as u16).to_be_bytes());
    body.extend_from_slice(tb);
    body.push(0x00); // MQTT 5.0 Properties length = 0
    body.extend_from_slice(payload);

    let mut pkt = vec![0x30u8];
    let mut rem = body.len();
    loop {
        let mut b = (rem % 128) as u8;
        rem /= 128;
        if rem > 0 {
            b |= 0x80;
        }
        pkt.push(b);
        if rem == 0 {
            break;
        }
    }
    pkt.extend_from_slice(&body);
    pkt
}

async fn read_mqtt_wire_pkt(sock: &mut TcpStream) -> Option<(u8, Vec<u8>)> {
    let first = sock.read_u8().await.ok()?;
    let mut mul = 1usize;
    let mut rem = 0usize;
    loop {
        let b = sock.read_u8().await.ok()?;
        rem += usize::from(b & 0x7f) * mul;
        if (b & 0x80) == 0 {
            break;
        }
        mul *= 128;
    }
    let mut body = vec![0u8; rem];
    if rem > 0 {
        sock.read_exact(&mut body).await.ok()?;
    }
    Some((first, body))
}

#[tokio::test]
#[ignore = "needs bwrap, Landlock, seccomp, delegated cgroup v2 and pre-built sil fixtures; run scripts/ci/run-sandbox-and-sil-tests.sh"]
async fn stage04_sandboxed_mqtt_sparkplug_consumer_through_uds_and_policy_gate() {
    let sandbox_exec = support::sandbox_exec();
    let mqtt_bin = support::workspace_bin("sensifai-connector-mqtt", "sensifai-connector-mqtt");

    let saw_client_publish = Arc::new(AtomicBool::new(false));
    let saw_flag = Arc::clone(&saw_client_publish);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let broker_port = listener.local_addr().unwrap().port();
    let msgs = build_spb_fixture_messages();

    let broker_task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let saw_flag = Arc::clone(&saw_flag);
            let msgs = msgs.clone();
            tokio::spawn(async move {
                while let Some((hdr, body)) = read_mqtt_wire_pkt(&mut sock).await {
                    match hdr >> 4 {
                        1 => {
                            let _ = sock.write_all(&[0x20, 0x03, 0x00, 0x00, 0x00]).await;
                        }
                        3 => {
                            saw_flag.store(true, Ordering::SeqCst);
                        }
                        8 => {
                            let pk_hi = body.first().copied().unwrap_or(0);
                            let pk_lo = body.get(1).copied().unwrap_or(1);
                            let _ = sock
                                .write_all(&[0x90, 0x04, pk_hi, pk_lo, 0x00, 0x01])
                                .await;
                            for (topic, payload) in &msgs {
                                let _ = sock.write_all(&mqtt_v5_publish_pkt(topic, payload)).await;
                            }
                        }
                        12 => {
                            let _ = sock.write_all(&[0xD0, 0x00]).await;
                        }
                        14 => break,
                        _ => {}
                    }
                }
            });
        }
    });

    let td = tempfile::Builder::new()
        .prefix("sensifai-s4-mqtt-")
        .tempdir()
        .unwrap();
    let sk = SigningKey::from_bytes(&[84u8; 32]);
    let caps = CapabilityFlags {
        supports_browse: true,
        supports_subscribe: true,
        supports_history: false,
        supports_aggregates: false,
        supports_alarms: false,
        supports_tls: false,
        supports_metadata_units: true,
        supports_controlled_write: false,
    };
    let staging = td.path().join("staging");
    let (signed_bin, manifest) = prepare_signed_connector(SignedPackageSpec {
        bin_path: &mqtt_bin,
        staging_dir: &staging,
        staged_name: "sensifai-mqtt-consumer.bin",
        connector_id: "sensifai-mqtt-consumer",
        connector_version: env!("CARGO_PKG_VERSION"),
        protocol_family: "mqtt-sparkplug-b",
        spdx_license: "Apache-2.0",
        caps,
        key_id: "stage04-mqtt-key",
        signing_key: &sk,
    });

    let now = now_unix();
    let mut trust = SigningKeyTrustStore::new();
    trust.add_key(TrustedSigningKey {
        key_id: "stage04-mqtt-key".into(),
        verifying_key: sk.verifying_key(),
        valid_from_unix: now - 3600,
        valid_until_unix: now + 86400,
        state: TrustedKeyState::Active,
    });
    let mut pol = SupervisorCapabilityPolicy::new();
    pol.allow_connector(
        "sensifai-mqtt-consumer",
        AuthorizedConnectorPolicy {
            allowed_protocol_families: BTreeSet::from(["mqtt-sparkplug-b".into()]),
            max_capabilities: caps,
            max_memory_mb: 256,
            max_cpu_percent: 100,
            max_pids: 64,
            max_open_files: 128,
            max_grpc_message_bytes: 1_048_576,
            allow_udp_dns: false,
        },
    );

    let tenant = TenantId::new("sil-tenant").unwrap();
    let audit = Arc::new(InMemoryAuditLedger::default());
    let mut sup = ConnectorSupervisor::new(
        trust,
        pol,
        td.path().join("runtime"),
        sandbox_exec,
        audit.clone(),
        tenant.clone(),
    )
    .unwrap();

    let mut conn = sup
        .launch(
            "mqtt-sil-1",
            ConnectorLaunchSpec {
                connector_binary_path: signed_bin,
                manifest,
                approved_ot_endpoints: vec![ApprovedOtEndpoint {
                    endpoint_id: "sil-mqtt-broker".into(),
                    target_addr: format!("127.0.0.1:{broker_port}").parse().unwrap(),
                    local_sandbox_port: broker_port,
                    protocol_name: "mqtt-sparkplug-b".into(),

                    guard: sensifai_connector_runtime::ProtocolGuard::OpaqueTransparent,
                }],
                extra_args: vec![
                    "--broker-host".into(),
                    "127.0.0.1".into(),
                    "--broker-port".into(),
                    broker_port.to_string(),
                    "--mqtt-version".into(),
                    "5.0".into(),
                    "--sparkplug".into(),
                    "true".into(),
                    "--topic".into(),
                    "spBv1.0/plant1/+/edge01/#".into(),
                    "--source-id".into(),
                    "sil-mqtt-spb".into(),
                    "--tenant-id".into(),
                    "sil-tenant".into(),
                ],
                extra_ro_paths: vec![],
                extra_env_allowlist: BTreeMap::new(),
                isolation_mode: IsolationMode::ProductionMandatory,
                verify_options: BinaryVerifyOptions {
                    trusted_root: Some(staging),
                    require_exec_bit: true,
                    gateway_version: Version::parse("0.1.0-alpha.1").unwrap(),
                    target_platform: std::env::consts::OS.into(),
                    target_arch: std::env::consts::ARCH.into(),
                    now_unix: now,
                },
                restart_policy: RestartPolicy::default(),
            },
        )
        .await
        .expect("launch sandboxed sensifai-mqtt-consumer");

    assert_eq!(conn.state(), ConnectorState::Running);
    let source_id = SourceId::new("sil-mqtt-spb").unwrap();
    let adapter = SupervisedUdsConnectorAdapter::from_supervised(&conn, source_id.clone()).unwrap();
    let tenant = TenantId::new("sil-tenant").unwrap();

    // Poll until Sparkplug NBIRTH/DBIRTH/DDATA lands
    let mut ready = false;
    for _ in 0..30 {
        if let Ok((true, _)) = adapter.diagnose().await
            && adapter
                .read_batch(
                    &tenant,
                    &[TagId::new("spb.plant1.edge01.boiler1.Reactor_Temp").unwrap()],
                )
                .await
                .is_ok()
        {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        ready,
        "sandboxed MQTT Sparkplug consumer did not ingest DDATA in time"
    );

    let mut principals = BTreeMap::new();
    principals.insert(
        "sil-op".into(),
        AuthenticationContext {
            caller_sub: "sil-operator".into(),
            mechanism: AuthMechanism::LocalOfflineRbac,
            tenant_id: tenant.clone(),
            allowed_site: "sil-plant".into(),
            roles: vec!["operator".into()],
        },
    );
    let idp = Arc::new(LocalOfflineIdentityProvider::new(principals));
    let bundle = PolicyBundle::default_v1_bundle(&["corp/sil-plant"]);
    let policy = Arc::new(RegorusPolicyEngine::from_verified_bundle(&bundle).unwrap());
    let uc = ReadSnapshotUseCase::new(
        idp,
        policy,
        audit.clone(),
        OperationalSafetyConstraint::default(),
    );

    let snap = uc
        .execute(
            &adapter,
            ReadSnapshotRequest {
                credential_token: "sil-op".into(),
                asset_path: AssetPath::parse("corp/sil-plant/area-1").unwrap(),
                source_id,
                protocol: ProtocolFamily::SparkplugBConsumer,
                tags: vec![TagId::new("spb.plant1.edge01.boiler1.Reactor_Temp").unwrap()],
                requests_write_action: false,
                targets_sis_zone: false,
                raw_sql_requested: false,
                now_ns: 1_700_000_003_000,
            },
        )
        .await
        .expect("sandboxed SIL Sparkplug read through UseCase");
    assert_eq!(snap.samples.len(), 1);
    assert_eq!(snap.samples[0].quality, DataQuality::Good);
    assert_eq!(snap.samples[0].clock_origin, ClockOrigin::ProtocolSource);
    assert_eq!(snap.samples[0].unit.as_ref().unwrap().as_str(), "degC");
    assert!(matches!(
        snap.samples[0].value,
        TypedValue::F64(v) if (v - f64::from(92.75_f32)).abs() < 1e-5
    ));
    assert!(
        !saw_client_publish.load(Ordering::SeqCst),
        "passive MQTT client unexpectedly transmitted a PUBLISH frame!"
    );

    conn.stop().await.unwrap();
    broker_task.abort();
}

#[tokio::test]
#[ignore = "needs the live Docker SIL lab (SENSIFAI_RUN_SIL_DOCKER=1); run scripts/ci/run-sandbox-and-sil-tests.sh"]
async fn stage04_sandboxed_go_opcua_worker_against_live_sil_docker() {
    support::require_opt_in("SENSIFAI_RUN_SIL_DOCKER");

    let sandbox_exec = support::sandbox_exec();
    let opcua_bin = support::external_fixture(
        &["connectors/opcua-go/target/sensifai-opcua-go"],
        "cd connectors/opcua-go && CGO_ENABLED=0 go build -o target/sensifai-opcua-go .",
    );

    let pre_audit_bytes = http_get_local("/audit").await;
    let pre_audit: serde_json::Value = serde_json::from_slice(&pre_audit_bytes).unwrap();
    assert_eq!(pre_audit["opcua_writes_executed"], 0);

    let trusted_der = http_get_local("/trusted-cert.der").await;
    assert!(
        trusted_der.starts_with(&[0x30]),
        "expected DER X.509 certificate"
    );

    let td = tempfile::Builder::new()
        .prefix("sensifai-s4-opcua-")
        .tempdir()
        .unwrap();
    let certs_dir = td.path().join("certs");
    fs::create_dir_all(&certs_dir).unwrap();
    let trusted_der_path = certs_dir.join("trusted-sim-ot.der");
    fs::write(&trusted_der_path, &trusted_der).unwrap();
    fs::set_permissions(&trusted_der_path, fs::Permissions::from_mode(0o444)).unwrap();

    let sk = SigningKey::from_bytes(&[85u8; 32]);
    let caps = CapabilityFlags {
        supports_browse: true,
        supports_subscribe: true,
        supports_history: true,
        supports_aggregates: false,
        supports_alarms: false,
        supports_tls: true,
        supports_metadata_units: true,
        supports_controlled_write: false,
    };
    let staging = td.path().join("staging");
    let (signed_bin, manifest) = prepare_signed_connector(SignedPackageSpec {
        bin_path: &opcua_bin,
        staging_dir: &staging,
        staged_name: "sensifai-opcua-go.bin",
        connector_id: "sensifai-opcua-go",
        connector_version: "0.1.0",
        protocol_family: "opcua",
        spdx_license: "MIT",
        caps,
        key_id: "stage04-opcua-key",
        signing_key: &sk,
    });

    let now = now_unix();
    let mut trust = SigningKeyTrustStore::new();
    trust.add_key(TrustedSigningKey {
        key_id: "stage04-opcua-key".into(),
        verifying_key: sk.verifying_key(),
        valid_from_unix: now - 3600,
        valid_until_unix: now + 86400,
        state: TrustedKeyState::Active,
    });
    let mut pol = SupervisorCapabilityPolicy::new();
    pol.allow_connector(
        "sensifai-opcua-go",
        AuthorizedConnectorPolicy {
            allowed_protocol_families: BTreeSet::from(["opcua".into()]),
            max_capabilities: caps,
            max_memory_mb: 256,
            max_cpu_percent: 100,
            max_pids: 64,
            max_open_files: 128,
            max_grpc_message_bytes: 1_048_576,
            allow_udp_dns: false,
        },
    );

    let tenant = TenantId::new("sil-tenant").unwrap();
    let audit = Arc::new(InMemoryAuditLedger::default());
    let mut sup = ConnectorSupervisor::new(
        trust,
        pol,
        td.path().join("runtime"),
        sandbox_exec,
        audit.clone(),
        tenant.clone(),
    )
    .unwrap();

    // 1. Trusted Basic256Sha256 SignAndEncrypt OPC UA endpoint (14840)
    let mut conn = sup
        .launch(
            "opcua-sil-trusted",
            ConnectorLaunchSpec {
                connector_binary_path: signed_bin.clone(),
                manifest: manifest.clone(),
                approved_ot_endpoints: vec![ApprovedOtEndpoint {
                    endpoint_id: "sil-opcua-trusted".into(),
                    target_addr: "127.0.0.1:14840".parse().unwrap(),
                    local_sandbox_port: 14840,
                    protocol_name: "opcua".into(),

                    guard: sensifai_connector_runtime::ProtocolGuard::OpaqueTransparent,
                }],
                extra_args: vec![
                    "--opcua-url".into(),
                    "opc.tcp://127.0.0.1:14840/".into(),
                    "--trusted-cert-der".into(),
                    trusted_der_path.display().to_string(),
                    "--source-id".into(),
                    "sil-opcua".into(),
                ],
                extra_ro_paths: vec![certs_dir.clone()],
                extra_env_allowlist: BTreeMap::new(),
                isolation_mode: IsolationMode::ProductionMandatory,
                verify_options: BinaryVerifyOptions {
                    trusted_root: Some(staging.clone()),
                    require_exec_bit: true,
                    gateway_version: Version::parse("0.1.0-alpha.1").unwrap(),
                    target_platform: std::env::consts::OS.into(),
                    target_arch: std::env::consts::ARCH.into(),
                    now_unix: now,
                },
                restart_policy: RestartPolicy::default(),
            },
        )
        .await
        .expect("launch sandboxed sensifai-opcua-go");
    assert_eq!(conn.state(), ConnectorState::Running);

    let source_id = SourceId::new("sil-opcua").unwrap();
    let adapter = SupervisedUdsConnectorAdapter::from_supervised(&conn, source_id.clone()).unwrap();
    let (ok, diag_detail) = adapter.diagnose().await.unwrap();
    assert!(ok, "OPC UA trusted diagnose failed: {diag_detail}");

    let mut principals = BTreeMap::new();
    principals.insert(
        "sil-op".into(),
        AuthenticationContext {
            caller_sub: "sil-operator".into(),
            mechanism: AuthMechanism::LocalOfflineRbac,
            tenant_id: tenant.clone(),
            allowed_site: "sil-plant".into(),
            roles: vec!["operator".into()],
        },
    );
    let idp = Arc::new(LocalOfflineIdentityProvider::new(principals));
    let bundle = PolicyBundle::default_v1_bundle(&["corp/sil-plant"]);
    let policy = Arc::new(RegorusPolicyEngine::from_verified_bundle(&bundle).unwrap());
    let uc = ReadSnapshotUseCase::new(
        idp,
        policy,
        audit.clone(),
        OperationalSafetyConstraint::default(),
    );

    let snap = uc
        .execute(
            &adapter,
            ReadSnapshotRequest {
                credential_token: "sil-op".into(),
                asset_path: AssetPath::parse("corp/sil-plant/area-1").unwrap(),
                source_id: source_id.clone(),
                protocol: ProtocolFamily::OpcUaClient,
                tags: vec![
                    TagId::new("ns=2;i=1000").unwrap(),
                    TagId::new("ns=2;i=1001").unwrap(),
                    TagId::new("ns=2;i=1002").unwrap(),
                ],
                requests_write_action: false,
                targets_sis_zone: false,
                raw_sql_requested: false,
                now_ns: 1_700_000_004_000,
            },
        )
        .await
        .expect("sandboxed SIL OPC UA read through UseCase");
    assert_eq!(snap.samples.len(), 3);
    assert!(snap.samples.iter().all(|s| s.quality == DataQuality::Good));
    assert!(
        snap.samples
            .iter()
            .all(|s| s.clock_origin == ClockOrigin::ProtocolSource)
    );

    // Unauthorized site prefix blocked by Regorus
    let denied = uc
        .execute(
            &adapter,
            ReadSnapshotRequest {
                credential_token: "sil-op".into(),
                asset_path: AssetPath::parse("corp/other-plant/line").unwrap(),
                source_id: source_id.clone(),
                protocol: ProtocolFamily::OpcUaClient,
                tags: vec![TagId::new("ns=2;i=1000").unwrap()],
                requests_write_action: false,
                targets_sis_zone: false,
                raw_sql_requested: false,
                now_ns: 1_700_000_004_001,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(denied, AppError::ForbiddenByPolicy { .. }));

    // Direct hardened UDS RPC checks: Browse, DescribeNode, Subscribe stream, QueryHistory
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let mut raw_client = HardenedUdsClient::connect(
        conn.host_uds_path(),
        uid,
        gid,
        None,
        1_048_576,
        Duration::from_secs(5),
        Duration::from_secs(5),
    )
    .await
    .unwrap();

    let browse = raw_client.browse("sil-opcua", "", 1, 50).await.unwrap();
    assert!(
        !browse.nodes.is_empty(),
        "expected browsed OPC UA Objects children"
    );

    let desc = raw_client
        .inner_client_mut()
        .describe_node(tonic::Request::new(pb::DescribeNodeRequest {
            source_id: "sil-opcua".into(),
            node_id: "ns=2;i=1000".into(),
        }))
        .await
        .unwrap()
        .into_inner();
    assert!(desc.node.unwrap().readable);

    let mut sub_stream = raw_client
        .inner_client_mut()
        .subscribe(tonic::Request::new(pb::SubscribeRequest {
            source_id: "sil-opcua".into(),
            point_ids: vec!["ns=2;i=1000".into()],
            sampling_interval_ms: 100,
            publishing_interval_ms: 100,
            max_notifications_per_publish: 100,
        }))
        .await
        .unwrap()
        .into_inner();
    let first_notif = tokio::time::timeout(Duration::from_secs(5), sub_stream.message())
        .await
        .unwrap()
        .unwrap()
        .expect("expected live OPC UA subscription notification");
    assert_eq!(first_notif.points.len(), 1);
    drop(sub_stream);

    let hist_status = raw_client
        .inner_client_mut()
        .query_history(tonic::Request::new(pb::HistoryQueryRequest {
            source_id: "sil-opcua".into(),
            point_ids: vec!["ns=2;i=1000".into()],
            start_ts_ns: 1_700_000_000_000,
            end_ts_ns: 1_700_000_010_000,
            max_points: 10,
        }))
        .await
        .unwrap_err();
    assert!(
        matches!(
            hist_status.code(),
            tonic::Code::Unimplemented | tonic::Code::FailedPrecondition
        ),
        "unexpected HistoryRead status: {hist_status:?}"
    );

    conn.stop().await.unwrap();

    // 2. Rogue untrusted cert OPC UA endpoint (14841) MUST fail closed!
    let mut rogue_conn = sup
        .launch(
            "opcua-sil-rogue",
            ConnectorLaunchSpec {
                connector_binary_path: signed_bin,
                manifest,
                approved_ot_endpoints: vec![ApprovedOtEndpoint {
                    endpoint_id: "sil-opcua-rogue".into(),
                    target_addr: "127.0.0.1:14841".parse().unwrap(),
                    local_sandbox_port: 14841,
                    protocol_name: "opcua".into(),

                    guard: sensifai_connector_runtime::ProtocolGuard::OpaqueTransparent,
                }],
                extra_args: vec![
                    "--opcua-url".into(),
                    "opc.tcp://127.0.0.1:14841/".into(),
                    "--trusted-cert-der".into(),
                    trusted_der_path.display().to_string(),
                    "--source-id".into(),
                    "sil-opcua".into(),
                ],
                extra_ro_paths: vec![certs_dir],
                extra_env_allowlist: BTreeMap::new(),
                isolation_mode: IsolationMode::ProductionMandatory,
                verify_options: BinaryVerifyOptions {
                    trusted_root: Some(staging),
                    require_exec_bit: true,
                    gateway_version: Version::parse("0.1.0-alpha.1").unwrap(),
                    target_platform: std::env::consts::OS.into(),
                    target_arch: std::env::consts::ARCH.into(),
                    now_unix: now,
                },
                restart_policy: RestartPolicy::default(),
            },
        )
        .await
        .expect("launch sandboxed rogue probe");
    let rogue_adapter =
        SupervisedUdsConnectorAdapter::from_supervised(&rogue_conn, source_id).unwrap();
    let (rogue_ok, rogue_detail) = rogue_adapter.diagnose().await.unwrap();
    assert!(!rogue_ok, "rogue OPC UA cert unexpectedly succeeded!");
    assert!(
        rogue_detail.contains("untrusted") || rogue_detail.contains("rejected"),
        "unexpected rogue error detail: {rogue_detail}"
    );
    rogue_conn.stop().await.unwrap();

    // 3. Final simulator write audit invariant
    let post_audit_bytes = http_get_local("/audit").await;
    let post_audit: serde_json::Value = serde_json::from_slice(&post_audit_bytes).unwrap();
    assert_eq!(post_audit["opcua_writes_executed"], 0);
}
