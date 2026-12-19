use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use semver::Version;
use sensifai_application::{
    AppError, AuditPort, AuthMechanism, AuthenticationContext, ConnectorPort, InMemoryAuditLedger,
    LocalOfflineIdentityProvider, OperationalSafetyConstraint, ReadSnapshotRequest,
    ReadSnapshotUseCase,
};
use sensifai_connector_modbus::{
    ModbusConnectorService, ModbusWorkerIdentity, TokioModbusTcpTransport,
};
use sensifai_connector_proto::pb::industrial_connector_server::IndustrialConnectorServer;
use sensifai_connector_proto::{
    AuthorizedConnectorPolicy, CONTRACT_VERSION_V1, ConnectorManifest, MANIFEST_SCHEMA_V2,
    ManifestResourceLimits, ModbusEndpointMode, ModbusTcpConfig, PackageMetadata,
    RuntimeRequirements, SIGNING_ALGO_ED25519, SignedConnectorPackageManifest,
    SigningKeyTrustStore, SupervisorCapabilityPolicy, TransportProfile, TrustedKeyState,
    TrustedSigningKey, pb,
};
use sensifai_connector_runtime::adapter::pb_point_to_sample;
use sensifai_connector_runtime::{
    ApprovedOtEndpoint, BinaryVerifyOptions, ConnectorLaunchSpec, ConnectorState,
    ConnectorSupervisor, HardenedUdsClient, IsolationMode, RestartPolicy,
    SupervisedUdsConnectorAdapter,
};
use sensifai_domain::{
    AssetPath, CapabilityFlags, ClockOrigin, DataQuality, DomainError, ProtocolFamily, SourceId,
    TagId, TenantId, TypedValue,
};
use sensifai_modbus_map::ModbusDeviceMap;
use sensifai_policy_regorus::{PolicyBundle, RegorusPolicyEngine};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixListener};
use tokio_stream::wrappers::UnixListenerStream;

mod support;
use support::workspace_root;

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

async fn spawn_deterministic_modbus_tcp_responder() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let mut holding = [0u16; 64];
        let [b0, b1, b2, b3] = 123.456_f32.to_be_bytes();
        holding[0] = u16::from_be_bytes([b0, b1]);
        holding[1] = u16::from_be_bytes([b2, b3]);
        holding[2] = u16::from_be_bytes([b2, b3]);
        holding[3] = u16::from_be_bytes([b0, b1]);
        holding[4] = u16::from_be_bytes([b1, b0]);
        holding[5] = u16::from_be_bytes([b3, b2]);
        holding[6] = u16::from_be_bytes([b3, b2]);
        holding[7] = u16::from_be_bytes([b1, b0]);
        let [i0, i1, i2, i3] = (-42_i32).to_be_bytes();
        holding[8] = u16::from_be_bytes([i0, i1]);
        holding[9] = u16::from_be_bytes([i2, i3]);
        holding[10] = 0x1234;
        holding[11] = 0x5678;
        holding[12] = 2500;

        let mut input = [0u16; 16];
        for (i, slot) in input.iter_mut().enumerate() {
            *slot = 1000 + i as u16;
        }
        let coils = [true, false, true, false, true, false, true, false];

        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut hdr = [0u8; 6];
                while sock.read_exact(&mut hdr).await.is_ok() {
                    let (tid_hi, tid_lo) = (hdr[0], hdr[1]);
                    let msg_len = usize::from(u16::from_be_bytes([hdr[4], hdr[5]]));
                    if !(2..=260).contains(&msg_len) {
                        break;
                    }
                    let mut body = vec![0u8; msg_len];
                    if sock.read_exact(&mut body).await.is_err() {
                        break;
                    }
                    let (unit, fc) = (body[0], body[1]);
                    let mut out = vec![tid_hi, tid_lo, 0x00, 0x00, 0x00, 0x00, unit, fc];
                    match fc {
                        0x03 | 0x04 if body.len() >= 6 => {
                            let start = u16::from_be_bytes([body[2], body[3]]) as usize;
                            let cnt = u16::from_be_bytes([body[4], body[5]]) as usize;
                            let src = if fc == 0x03 { &holding[..] } else { &input[..] };
                            if start + cnt <= src.len() {
                                let byte_cnt = (cnt * 2) as u8;
                                out.push(byte_cnt);
                                for w in &src[start..start + cnt] {
                                    out.extend_from_slice(&w.to_be_bytes());
                                }
                            } else {
                                out[7] = fc | 0x80;
                                out.push(0x02);
                            }
                        }
                        0x01 | 0x02 if body.len() >= 6 => {
                            let start = u16::from_be_bytes([body[2], body[3]]) as usize;
                            let cnt = u16::from_be_bytes([body[4], body[5]]) as usize;
                            if start + cnt <= coils.len() && cnt <= 8 {
                                let mut byte = 0u8;
                                for i in 0..cnt {
                                    if coils[start + i] {
                                        byte |= 1 << i;
                                    }
                                }
                                out.push(1);
                                out.push(byte);
                            } else {
                                out[7] = fc | 0x80;
                                out.push(0x02);
                            }
                        }
                        _ => {
                            out[7] = fc | 0x80;
                            out.push(0x01);
                        }
                    }
                    let mbap_len = (out.len() - 6) as u16;
                    out[4..6].copy_from_slice(&mbap_len.to_be_bytes());
                    if sock.write_all(&out).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (addr, handle)
}

#[tokio::test]
async fn stage04_modbus_worker_through_uds_adapter_policy_and_audit() {
    let (mb_addr, mb_handle) = spawn_deterministic_modbus_tcp_responder().await;
    let map_path = workspace_root().join("connectors/modbus/maps/sil-reference-profile.yaml");
    let map = Arc::new(ModbusDeviceMap::from_yaml_file(&map_path).unwrap());

    let td = tempfile::Builder::new()
        .prefix("sensifai-s4-uds-")
        .tempdir()
        .unwrap();
    let ipc_dir = td.path().join("ipc");
    fs::create_dir_all(&ipc_dir).unwrap();
    fs::set_permissions(&ipc_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let sock_path = ipc_dir.join("modbus.sock");

    let tenant = TenantId::new("tenant-de-01").unwrap();
    let source_id = SourceId::new("sil-modbus").unwrap();

    let svc = ModbusConnectorService::new(
        ModbusWorkerIdentity {
            connector_id: "sensifai-modbus-tcp".into(),
            connector_version: "0.1.0".into(),
            self_sha256: "inproc-test".into(),
            tenant_id: tenant.clone(),
            source_id: source_id.clone(),
        },
        ModbusTcpConfig {
            source_id: "sil-modbus".into(),
            host: mb_addr.ip().to_string(),
            port: mb_addr.port(),
            unit_id: 1,
            endpoint_mode: ModbusEndpointMode::TcpPlaintext,
            request_timeout_ms: 1_500,
            min_poll_interval_ms: 100,
            max_registers_per_pdu: 125,
            max_coils_per_pdu: 2_000,
            max_register_coalesce_gap: 8,
            register_map_path: None,
        },
        map,
        Arc::new(TokioModbusTcpTransport::new(
            mb_addr,
            1,
            Duration::from_millis(1_000),
        )),
    )
    .unwrap();

    let listener = UnixListener::bind(&sock_path).unwrap();
    fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600)).unwrap();
    let incoming = UnixListenerStream::new(listener);
    let srv_task = tokio::spawn(async move {
        let _ = tonic::transport::Server::builder()
            .add_service(IndustrialConnectorServer::new(svc))
            .serve_with_incoming(incoming)
            .await;
    });

    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let client = HardenedUdsClient::connect(
        &sock_path,
        uid,
        gid,
        None,
        1_048_576,
        Duration::from_secs(2),
        Duration::from_secs(2),
    )
    .await
    .expect("hardened UDS connect");

    let manifest = ConnectorManifest {
        connector_id: "sensifai-modbus-tcp".into(),
        connector_version: "0.1.0".into(),
        contract_version: CONTRACT_VERSION_V1.into(),
        protocol_family: "modbus".into(),
        spdx_license: "Apache-2.0".into(),
        binary_sha256: "inproc-test".into(),
        ed25519_signature_hex: String::new(),
        capabilities: CapabilityFlags::read_only_default(),
    };
    let adapter = SupervisedUdsConnectorAdapter::new(
        source_id.clone(),
        TransportProfile::LocalUds {
            socket_path: sock_path.display().to_string(),
            require_same_uid: true,
        },
        manifest,
        CapabilityFlags::read_only_default(),
        client,
    );

    let (ok, detail) = adapter.diagnose().await.expect("diagnose");
    assert!(ok, "diagnose failed: {detail}");

    let mut principals = BTreeMap::new();
    principals.insert(
        "alice-op-tok".into(),
        AuthenticationContext {
            caller_sub: "alice".into(),
            mechanism: AuthMechanism::LocalOfflineRbac,
            tenant_id: tenant.clone(),
            allowed_site: "plant-de-01".into(),
            roles: vec!["operator".into()],
        },
    );
    let idp = Arc::new(LocalOfflineIdentityProvider::new(principals));
    let bundle = PolicyBundle::default_v1_bundle(&["corp/plant-de-01/utilities"]);
    let policy = Arc::new(RegorusPolicyEngine::from_verified_bundle(&bundle).unwrap());
    let audit = Arc::new(InMemoryAuditLedger::default());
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
                credential_token: "alice-op-tok".into(),
                asset_path: AssetPath::parse("corp/plant-de-01/utilities/pump-1").unwrap(),
                source_id: source_id.clone(),
                protocol: ProtocolFamily::ModbusTcpClient,
                tags: vec![
                    TagId::new("float_abcd_degC").unwrap(),
                    TagId::new("float_dcba_degC").unwrap(),
                    TagId::new("signed_i32_bar").unwrap(),
                    TagId::new("scaled_u16_degC").unwrap(),
                    TagId::new("input_reg_0").unwrap(),
                    TagId::new("coil_pump_run_0").unwrap(),
                ],
                requests_write_action: false,
                targets_sis_zone: false,
                raw_sql_requested: false,
                now_ns: 1_700_000_000_000,
            },
        )
        .await
        .expect("authorized ReadSnapshotUseCase through Modbus UDS worker");
    assert_eq!(snap.samples.len(), 6);
    assert!(snap.samples.iter().all(|s| s.quality == DataQuality::Good));
    assert!(
        snap.samples
            .iter()
            .all(|s| s.clock_origin == ClockOrigin::GatewayIngestFallback)
    );
    assert_eq!(snap.provenance.data_quality_coverage_pct, 100.0);
    assert!(matches!(
        snap.samples[0].value,
        TypedValue::F64(v) if (v - f64::from(123.456_f32)).abs() < 1e-6
    ));
    assert_eq!(snap.samples[2].value, TypedValue::I64(-42));
    assert_eq!(snap.samples[3].value, TypedValue::F64(250.0));
    assert_eq!(snap.samples[4].value, TypedValue::I64(1000));
    assert_eq!(snap.samples[5].value, TypedValue::Bool(true));

    // Negative 1: Disallowed site prefix blocked at Regorus BEFORE connector IPC
    let denied = uc
        .execute(
            &adapter,
            ReadSnapshotRequest {
                credential_token: "alice-op-tok".into(),
                asset_path: AssetPath::parse("corp/plant-de-01/restricted-sis/valve").unwrap(),
                source_id: source_id.clone(),
                protocol: ProtocolFamily::ModbusTcpClient,
                tags: vec![TagId::new("float_abcd_degC").unwrap()],
                requests_write_action: false,
                targets_sis_zone: false,
                raw_sql_requested: false,
                now_ns: 1_700_000_000_001,
            },
        )
        .await
        .expect_err("unauthorized prefix must fail closed");
    assert!(matches!(denied, AppError::ForbiddenByPolicy { .. }));
    assert_eq!(audit.records().unwrap().len(), 2);

    // Negative 2: Poisoned worker sneaking numeric payload on BadComm fails quality check
    let spoofed = pb::DataPoint {
        point_id: "float_abcd_degC".into(),
        source_timestamp_ns: 100,
        ingest_timestamp_ns: 100,
        has_source_timestamp: false,
        clock_origin: pb::ClockOrigin::GatewayIngestFallback as i32,
        value: Some(pb::data_point::Value::Float64Val(999.0)),
        quality: Some(pb::DataQuality {
            status: pb::data_quality::Status::BadComm as i32,
            protocol_status_code: 0x8000_0000,
            detail: "bad link".into(),
        }),
        engineering_unit: "degC".into(),
    };
    let err = pb_point_to_sample(&tenant, &source_id, spoofed).unwrap_err();
    assert!(matches!(
        err,
        AppError::Domain(DomainError::QualityInvariantViolation { .. })
    ));

    srv_task.abort();
    mb_handle.abort();
}

#[tokio::test]
#[ignore = "needs the live Docker SIL lab (SENSIFAI_RUN_SIL_DOCKER=1); run scripts/ci/run-sandbox-and-sil-tests.sh"]
async fn stage04_sandboxed_modbus_worker_against_live_sil_docker() {
    support::require_opt_in("SENSIFAI_RUN_SIL_DOCKER");

    let root = workspace_root();
    let sandbox_exec = support::sandbox_exec();
    let modbus_bin =
        support::workspace_bin("sensifai-connector-modbus", "sensifai-connector-modbus");

    let maps_dir = root.join("connectors/modbus/maps");
    let map_file = maps_dir.join("sil-reference-profile.yaml");

    let td = tempfile::Builder::new()
        .prefix("sensifai-s4-sil-")
        .tempdir()
        .unwrap();
    let staging = td.path().join("staging");
    fs::create_dir_all(&staging).unwrap();
    fs::set_permissions(&staging, fs::Permissions::from_mode(0o700)).unwrap();

    let signed_bin = staging.join("sensifai-modbus-tcp.bin");
    fs::copy(&modbus_bin, &signed_bin).unwrap();
    fs::set_permissions(&signed_bin, fs::Permissions::from_mode(0o700)).unwrap();
    let bin_bytes = fs::read(&signed_bin).unwrap();
    let sha = hex::encode(Sha256::digest(&bin_bytes));

    let sk = SigningKey::from_bytes(&[83u8; 32]);
    let now = now_unix();
    let mut manifest = SignedConnectorPackageManifest {
        manifest_schema_version: MANIFEST_SCHEMA_V2.into(),
        connector_id: "sensifai-modbus-tcp".into(),
        connector_version: env!("CARGO_PKG_VERSION").into(),
        platform: std::env::consts::OS.into(),
        arch: std::env::consts::ARCH.into(),
        binary_sha256: sha,
        contract_version: CONTRACT_VERSION_V1.into(),
        gateway_compat_range: ">=0.1.0-alpha.1, <0.2.0".into(),
        key_id: "stage04-sil-key".into(),
        signing_algorithm: SIGNING_ALGO_ED25519.into(),
        created_at_unix: now - 60,
        expires_at_unix: now + 3600,
        capabilities: CapabilityFlags::read_only_default(),
        resource_limits: ManifestResourceLimits {
            max_memory_mb: 256,
            max_cpu_percent: 100,
            max_pids: 32,
            max_open_files: 128,
            max_grpc_message_bytes: 512 * 1024,
            startup_timeout_ms: 5_000,
            ..ManifestResourceLimits::default()
        },
        runtime_requirements: RuntimeRequirements::default(),
        package_metadata: PackageMetadata {
            protocol_family: "modbus".into(),
            spdx_license: "Apache-2.0".into(),
            publisher: "Sensifai".into(),
            build_timestamp_unix: now - 60,
        },
        ed25519_signature_hex: String::new(),
    };
    manifest.sign(&sk).unwrap();

    let mut trust = SigningKeyTrustStore::new();
    trust.add_key(TrustedSigningKey {
        key_id: "stage04-sil-key".into(),
        verifying_key: sk.verifying_key(),
        valid_from_unix: now - 3600,
        valid_until_unix: now + 86400,
        state: TrustedKeyState::Active,
    });
    let mut pol = SupervisorCapabilityPolicy::new();
    pol.allow_connector(
        "sensifai-modbus-tcp",
        AuthorizedConnectorPolicy {
            allowed_protocol_families: BTreeSet::from(["modbus".into()]),
            max_capabilities: CapabilityFlags::read_only_default(),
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
            "modbus-sil-1",
            ConnectorLaunchSpec {
                connector_binary_path: signed_bin,
                manifest,
                approved_ot_endpoints: vec![ApprovedOtEndpoint {
                    endpoint_id: "sil-modbus".into(),
                    target_addr: "127.0.0.1:15020".parse().unwrap(),
                    local_sandbox_port: 15020,
                    protocol_name: "modbus".into(),

                    guard: sensifai_connector_runtime::ProtocolGuard::ModbusTcpReadOnly,
                }],
                extra_args: vec![
                    "--modbus-addr".into(),
                    "127.0.0.1:15020".into(),
                    "--map-yaml".into(),
                    map_file.display().to_string(),
                    "--source-id".into(),
                    "sil-modbus".into(),
                    "--tenant-id".into(),
                    "sil-tenant".into(),
                ],
                extra_ro_paths: vec![maps_dir],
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
        .expect("launch sandboxed sensifai-modbus-tcp");

    assert_eq!(conn.state(), ConnectorState::Running);

    let source_id = SourceId::new("sil-modbus").unwrap();
    let adapter = SupervisedUdsConnectorAdapter::from_supervised(&conn, source_id.clone()).unwrap();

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
                protocol: ProtocolFamily::ModbusTcpClient,
                tags: vec![
                    TagId::new("float_abcd_degC").unwrap(),
                    TagId::new("float_cdab_degC").unwrap(),
                    TagId::new("float_badc_degC").unwrap(),
                    TagId::new("float_dcba_degC").unwrap(),
                    TagId::new("signed_i32_bar").unwrap(),
                    TagId::new("unsigned_u32_raw").unwrap(),
                    TagId::new("scaled_u16_degC").unwrap(),
                    TagId::new("input_reg_0").unwrap(),
                    TagId::new("coil_pump_run_0").unwrap(),
                    TagId::new("discrete_interlock_1").unwrap(),
                ],
                requests_write_action: false,
                targets_sis_zone: false,
                raw_sql_requested: false,
                now_ns: 1_700_000_000_100,
            },
        )
        .await
        .expect("sandboxed SIL modbus read");
    assert_eq!(snap.samples.len(), 10);
    assert!(snap.samples.iter().all(|s| s.quality == DataQuality::Good));

    // Confirm simulator received zero Modbus writes
    let mut http = TcpStream::connect("127.0.0.1:19100").await.unwrap();
    http.write_all(b"GET /audit HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut body = String::new();
    http.read_to_string(&mut body).await.unwrap();
    let json_start = body.find('{').unwrap();
    let audit_json: serde_json::Value = serde_json::from_str(&body[json_start..]).unwrap();
    assert_eq!(audit_json["modbus_writes_executed"], 0);

    conn.stop().await.unwrap();
}
