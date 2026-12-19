use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use semver::Version;
use sensifai_application::InMemoryAuditLedger;
use sensifai_connector_proto::{
    AuthorizedConnectorPolicy, CONTRACT_VERSION_V1, MANIFEST_SCHEMA_V2, ManifestResourceLimits,
    PackageMetadata, RuntimeRequirements, SIGNING_ALGO_ED25519, SignedConnectorPackageManifest,
    SigningKeyTrustStore, SupervisorCapabilityPolicy, TrustedKeyState, TrustedSigningKey, pb,
};
use sensifai_connector_runtime::{
    ApprovedOtEndpoint, BinaryVerifyOptions, ConnectorLaunchSpec, ConnectorState,
    ConnectorSupervisor, IsolationMode, RestartPolicy,
};
use sensifai_domain::{CapabilityFlags, TenantId};
use sha2::{Digest, Sha256};

mod support;
use support::workspace_root;

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn http_get_raw(addr: &str, path: &str) -> Vec<u8> {
    let mut s = TcpStream::connect(addr).expect("connect SIL control endpoint");
    s.set_read_timeout(Some(Duration::from_secs(3))).ok();
    let req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    s.write_all(req.as_bytes()).unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).unwrap();
    let marker = b"\r\n\r\n";
    let pos = raw
        .windows(4)
        .position(|w| w == marker)
        .expect("valid HTTP response");
    raw[pos + 4..].to_vec()
}

fn sil_audit() -> serde_json::Value {
    let body = http_get_raw("127.0.0.1:19100", "/audit");
    serde_json::from_slice(&body).expect("SIL audit JSON")
}

fn sil_set_fault(query: &str) {
    let _ = http_get_raw("127.0.0.1:19100", &format!("/fault?{query}"));
}

fn sign_bin(
    staging: &Path,
    src_bin: &Path,
    connector_id: &str,
    protocol: &str,
    supports_subscribe: bool,
    sk: &SigningKey,
) -> (PathBuf, SignedConnectorPackageManifest) {
    let dest = staging.join(format!("{connector_id}.bin"));
    fs::copy(src_bin, &dest).unwrap();
    fs::set_permissions(&dest, fs::Permissions::from_mode(0o700)).unwrap();
    let bytes = fs::read(&dest).unwrap();
    let sha = hex::encode(Sha256::digest(&bytes));
    let now = now_unix();
    let mut m = SignedConnectorPackageManifest {
        manifest_schema_version: MANIFEST_SCHEMA_V2.into(),
        connector_id: connector_id.into(),
        connector_version: "0.1.0".into(),
        platform: std::env::consts::OS.into(),
        arch: std::env::consts::ARCH.into(),
        binary_sha256: sha,
        contract_version: CONTRACT_VERSION_V1.into(),
        gateway_compat_range: ">=0.1.0-alpha.1, <0.2.0".into(),
        key_id: "stage03-sil-key".into(),
        signing_algorithm: SIGNING_ALGO_ED25519.into(),
        created_at_unix: now - 60,
        expires_at_unix: now + 3600,
        capabilities: CapabilityFlags {
            supports_browse: true,
            supports_subscribe,
            supports_history: false,
            supports_aggregates: false,
            supports_alarms: false,
            supports_tls: true,
            supports_metadata_units: true,
            supports_controlled_write: false,
        },
        resource_limits: ManifestResourceLimits {
            max_memory_mb: 128,
            max_cpu_percent: 100,
            max_pids: 32,
            max_open_files: 64,
            startup_timeout_ms: 8_000,
            shutdown_timeout_ms: 1_500,
            request_timeout_ms: 5_000,
            max_grpc_message_bytes: 2 * 1024 * 1024,
        },
        runtime_requirements: RuntimeRequirements::default(),
        package_metadata: PackageMetadata {
            protocol_family: protocol.into(),
            spdx_license: "Apache-2.0".into(),
            publisher: "Sensifai-SIL".into(),
            build_timestamp_unix: now - 60,
        },
        ed25519_signature_hex: String::new(),
    };
    m.sign(sk).unwrap();
    (dest, m)
}

fn make_supervisor(
    root: &Path,
    sk: &SigningKey,
    connectors: &[(&str, &str)],
) -> ConnectorSupervisor {
    let now = now_unix();
    let mut trust = SigningKeyTrustStore::new();
    trust.add_key(TrustedSigningKey {
        key_id: "stage03-sil-key".into(),
        verifying_key: sk.verifying_key(),
        valid_from_unix: now - 3600,
        valid_until_unix: now + 86400,
        state: TrustedKeyState::Active,
    });
    let mut pol = SupervisorCapabilityPolicy::new();
    for &(cid, proto) in connectors {
        pol.allow_connector(
            cid,
            AuthorizedConnectorPolicy {
                allowed_protocol_families: BTreeSet::from([proto.into()]),
                max_capabilities: CapabilityFlags {
                    supports_browse: true,
                    supports_subscribe: true,
                    supports_history: false,
                    supports_aggregates: false,
                    supports_alarms: false,
                    supports_tls: true,
                    supports_metadata_units: true,
                    supports_controlled_write: false,
                },
                max_memory_mb: 256,
                max_cpu_percent: 100,
                max_pids: 48,
                max_open_files: 128,
                max_grpc_message_bytes: 4 * 1024 * 1024,
                allow_udp_dns: false,
            },
        );
    }
    let audit = Arc::new(InMemoryAuditLedger::default());
    let sandbox_exec = support::sandbox_exec();
    ConnectorSupervisor::new(
        trust,
        pol,
        root.join("rt"),
        sandbox_exec,
        audit,
        TenantId::new("sil-docker-lab").unwrap(),
    )
    .unwrap()
}

fn pct(sorted_us: &[u64], q: f64) -> u64 {
    if sorted_us.is_empty() {
        return 0;
    }
    let idx = (((sorted_us.len() - 1) as f64) * q).round() as usize;
    sorted_us[idx.min(sorted_us.len() - 1)]
}

fn self_rss_kb() -> u64 {
    fs::read_to_string("/proc/self/status")
        .unwrap_or_default()
        .lines()
        .find_map(|l| l.strip_prefix("VmRSS:"))
        .and_then(|v| v.split_whitespace().next())
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0)
}

#[tokio::test]
#[ignore = "needs the live Docker SIL lab (SENSIFAI_RUN_SIL_DOCKER=1); run scripts/ci/run-sandbox-and-sil-tests.sh"]
async fn sil_e2e_modbus_opcua_fault_injection_and_zero_writes() {
    support::require_opt_in("SENSIFAI_RUN_SIL_DOCKER");

    let root = workspace_root();
    let sil_bin = root.join("sil/fixtures/target/release/sil-connector-ro");
    assert!(sil_bin.is_file(), "missing release sil-connector-ro binary");

    let td = tempfile::Builder::new()
        .prefix("sensifai-sil-e2e-")
        .tempdir()
        .unwrap();
    let staging = td.path().join("staging");
    let cert_dir = td.path().join("trusted-certs");
    fs::create_dir_all(&staging).unwrap();
    fs::create_dir_all(&cert_dir).unwrap();
    fs::set_permissions(&staging, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&cert_dir, fs::Permissions::from_mode(0o755)).unwrap();

    // Fetch pinned SIL OPC UA DER cert via host test harness (connector never has port 19100!)
    let cert_bytes = http_get_raw("127.0.0.1:19100", "/trusted-cert.der");
    assert!(cert_bytes.len() > 200, "expected valid SIL server DER cert");
    let cert_file = cert_dir.join("sil-trusted.der");
    fs::write(&cert_file, &cert_bytes).unwrap();
    fs::set_permissions(&cert_file, fs::Permissions::from_mode(0o444)).unwrap();

    sil_set_fault("latency_ms=0&disconnect_every=0&malformed=0");

    let sk = SigningKey::from_bytes(&[88u8; 32]);
    let (bin, manifest) = sign_bin(
        &staging,
        &sil_bin,
        "sil-ot-ro",
        "opcua+modbus-sil",
        false,
        &sk,
    );
    let mut sup = make_supervisor(td.path(), &sk, &[("sil-ot-ro", "opcua+modbus-sil")]);

    let approved = vec![
        ApprovedOtEndpoint {
            endpoint_id: "sil-modbus".into(),
            target_addr: "127.0.0.1:15020".parse().unwrap(),
            local_sandbox_port: 15020,
            protocol_name: "modbus-tcp".into(),

            guard: sensifai_connector_runtime::ProtocolGuard::ModbusTcpReadOnly,
        },
        ApprovedOtEndpoint {
            endpoint_id: "sil-opcua".into(),
            target_addr: "127.0.0.1:14840".parse().unwrap(),
            local_sandbox_port: 14840,
            protocol_name: "opcua".into(),

            guard: sensifai_connector_runtime::ProtocolGuard::OpaqueTransparent,
        },
    ];

    let mut h = sup
        .launch(
            "sil-ro-1",
            ConnectorLaunchSpec {
                connector_binary_path: bin,
                manifest,
                approved_ot_endpoints: approved,
                extra_args: vec![
                    "--connector-id".into(),
                    "sil-ot-ro".into(),
                    "--modbus-addr".into(),
                    "127.0.0.1:15020".into(),
                    "--opcua-url".into(),
                    "opc.tcp://127.0.0.1:14840/".into(),
                    "--opcua-trusted-cert".into(),
                    cert_file.display().to_string(),
                ],
                extra_ro_paths: vec![cert_dir.clone()],
                extra_env_allowlist: BTreeMap::new(),
                isolation_mode: IsolationMode::ProductionMandatory,
                verify_options: BinaryVerifyOptions {
                    trusted_root: Some(staging),
                    gateway_version: Version::parse("0.1.0-alpha.1").unwrap(),
                    ..Default::default()
                },
                restart_policy: RestartPolicy::default(),
            },
        )
        .await
        .expect("launch sil-connector-ro inside sandbox");

    assert_eq!(h.state(), ConnectorState::Running);

    // 1. Authorized Modbus TCP read -> deterministic float 123.456 + Good quality
    let c = h.client.as_mut().unwrap();
    let mb_diag = c.diagnose("modbus").await.unwrap();
    assert!(mb_diag.ok, "Modbus diagnose failed: {}", mb_diag.detail);
    let mb_read = c
        .read_batch("modbus-1", vec!["modbus:hr:0:f32_abcd".into()])
        .await
        .unwrap();
    assert_eq!(mb_read.points.len(), 1);
    assert_eq!(
        mb_read.points[0].quality.as_ref().unwrap().status,
        pb::data_quality::Status::Good as i32
    );
    match mb_read.points[0].value {
        Some(pb::data_point::Value::Float64Val(v)) => assert!((v - 123.456).abs() < 0.01),
        ref other => panic!("unexpected modbus value: {other:?}"),
    }

    // 2. Authorized OPC UA Basic256Sha256 SignAndEncrypt read with pinned cert
    let ua_diag = c.diagnose("opcua").await.unwrap();
    assert!(ua_diag.ok, "OPC UA diagnose failed: {}", ua_diag.detail);
    let ua_read = c
        .read_batch("opcua-1", vec!["opcua:ns=2;i=1000".into()])
        .await
        .unwrap();
    assert_eq!(
        ua_read.points[0].quality.as_ref().unwrap().status,
        pb::data_quality::Status::Good as i32
    );

    // 3. Unapproved / rogue OPC UA port (14841) blocked fail-closed!
    let rogue = c.diagnose("opcua-rogue").await.unwrap();
    assert!(
        !rogue.ok,
        "rogue/unapproved OPC UA endpoint MUST be blocked: {}",
        rogue.detail
    );

    // 4. Fault Injection: Latency (120ms)
    sil_set_fault("latency_ms=120");
    let t_lat = Instant::now();
    let lat_res = h
        .client
        .as_mut()
        .unwrap()
        .read_batch("modbus-1", vec!["modbus:hr:0:f32_abcd".into()])
        .await
        .unwrap();
    assert!(t_lat.elapsed() >= Duration::from_millis(100));
    assert_eq!(
        lat_res.points[0].quality.as_ref().unwrap().status,
        pb::data_quality::Status::Good as i32
    );
    sil_set_fault("latency_ms=0");

    // 5. Fault Injection: Malformed Modbus PDU -> BadData & None value (never 0.0 coercion!)
    sil_set_fault("malformed=1");
    let mal_res = h
        .client
        .as_mut()
        .unwrap()
        .read_batch("modbus-1", vec!["modbus:hr:0:f32_abcd".into()])
        .await
        .unwrap();
    assert_eq!(
        mal_res.points[0].quality.as_ref().unwrap().status,
        pb::data_quality::Status::BadData as i32
    );
    assert!(mal_res.points[0].value.is_none());
    sil_set_fault("malformed=0");

    // 6. Fault Injection: Disconnect mid-stream -> BadComm, then recovery to Good
    sil_set_fault("disconnect_every=1");
    let disc_res = h
        .client
        .as_mut()
        .unwrap()
        .read_batch("modbus-1", vec!["modbus:hr:0:f32_abcd".into()])
        .await
        .unwrap();
    assert_eq!(
        disc_res.points[0].quality.as_ref().unwrap().status,
        pb::data_quality::Status::BadComm as i32
    );
    sil_set_fault("disconnect_every=0");
    let rec_res = h
        .client
        .as_mut()
        .unwrap()
        .read_batch("modbus-1", vec!["modbus:hr:0:f32_abcd".into()])
        .await
        .unwrap();
    assert_eq!(
        rec_res.points[0].quality.as_ref().unwrap().status,
        pb::data_quality::Status::Good as i32
    );

    // 7. Verify OtEgressBroker proxied real bytes & ZERO writes at simulator before probe
    let (conns, bytes) = h.egress_stats().unwrap();
    assert!(
        conns >= 6 && bytes > 500,
        "expected real proxied OT traffic"
    );
    h.stop().await.unwrap();

    let audit_before = sil_audit();
    assert_eq!(audit_before["modbus_write_attempts"], 0);
    assert_eq!(audit_before["modbus_writes_executed"], 0);
    assert_eq!(audit_before["opcua_writes_executed"], 0);
    assert!(audit_before["modbus_reads"].as_u64().unwrap() >= 4);

    // 8. Negative verification against simulator itself: raw Modbus FC=0x06 WriteSingleRegister rejected IllegalFunction
    let mut raw_mb = TcpStream::connect("127.0.0.1:15020").unwrap();
    // MBAP(tx=1, proto=0, len=6, unit=1) + FC=0x06 + addr=0x0000 + val=0x270f
    let write_frame: [u8; 12] = [
        0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x01, 0x06, 0x00, 0x00, 0x27, 0x0f,
    ];
    raw_mb.write_all(&write_frame).unwrap();
    let mut resp = [0u8; 16];
    let n = raw_mb.read(&mut resp).unwrap();
    assert!(
        n >= 9 && resp[7] == 0x86 && resp[8] == 0x01,
        "expected Modbus exception 0x86/IllegalFunction"
    );
    let audit_after = sil_audit();
    assert_eq!(audit_after["modbus_write_attempts"], 1);
    assert_eq!(audit_after["modbus_writes_executed"], 0);
}

#[tokio::test]
#[ignore = "benchmark: needs sandbox host capabilities and SENSIFAI_RUN_SIL_BENCH=1; run scripts/ci/run-sandbox-and-sil-tests.sh"]
async fn bench_stage03_supervisor_and_ipc_metrics() {
    support::require_opt_in("SENSIFAI_RUN_SIL_BENCH");

    let root = workspace_root();
    let adv_bin = support::external_fixture(
        &[
            "sil/fixtures/target/release/adversarial-connector",
            "sil/fixtures/target/debug/adversarial-connector",
        ],
        "cargo build --release --manifest-path sil/fixtures/Cargo.toml",
    );

    let td = tempfile::Builder::new()
        .prefix("sensifai-bench-")
        .tempdir()
        .unwrap();
    let staging = td.path().join("staging");
    fs::create_dir_all(&staging).unwrap();
    fs::set_permissions(&staging, fs::Permissions::from_mode(0o700)).unwrap();

    let sk = SigningKey::from_bytes(&[99u8; 32]);
    let (bin, manifest) = sign_bin(&staging, &adv_bin, "bench-conn", "opcua", true, &sk);
    let mut sup = make_supervisor(td.path(), &sk, &[("bench-conn", "opcua")]);

    let make_spec = |extra_args: Vec<String>| ConnectorLaunchSpec {
        connector_binary_path: bin.clone(),
        manifest: manifest.clone(),
        approved_ot_endpoints: Vec::new(),
        extra_args,
        extra_ro_paths: Vec::new(),
        extra_env_allowlist: BTreeMap::new(),
        isolation_mode: IsolationMode::ProductionMandatory,
        verify_options: BinaryVerifyOptions {
            trusted_root: Some(staging.clone()),
            gateway_version: Version::parse("0.1.0-alpha.1").unwrap(),
            ..Default::default()
        },
        restart_policy: RestartPolicy {
            max_restarts_before_quarantine: 5,
            base_backoff_ms: 10,
            max_backoff_ms: 50,
        },
    };

    let mut verify_samples = Vec::new();
    let mut launch_samples = Vec::new();
    for i in 0..5 {
        let mut h = sup
            .launch(
                &format!("cold-{i}"),
                make_spec(vec![
                    "--mode".into(),
                    "ok".into(),
                    "--connector-id".into(),
                    "bench-conn".into(),
                ]),
            )
            .await
            .unwrap();
        let m = h.metrics.as_ref().unwrap();
        verify_samples.push(m.verify_latency_us);
        launch_samples.push(m.launch_latency_us);
        h.stop().await.unwrap();
    }

    // IPC ReadBatch p50/p95/p99 + per-worker cgroup memory
    let mut ipc_h = sup
        .launch(
            "ipc-bench",
            make_spec(vec![
                "--mode".into(),
                "ok".into(),
                "--connector-id".into(),
                "bench-conn".into(),
            ]),
        )
        .await
        .unwrap();
    for _ in 0..10 {
        let _ = ipc_h
            .client
            .as_mut()
            .unwrap()
            .read_batch("s1", vec!["ns=2;i=1000".into(); 10])
            .await
            .unwrap();
    }
    let mut ipc_us = Vec::with_capacity(50);
    for _ in 0..50 {
        let t0 = Instant::now();
        let _ = ipc_h
            .client
            .as_mut()
            .unwrap()
            .read_batch("s1", vec!["ns=2;i=1000".into(); 10])
            .await
            .unwrap();
        ipc_us.push(t0.elapsed().as_micros() as u64);
    }
    let worker_mem_bytes = ipc_h.cgroup_memory_current().unwrap_or(0);
    ipc_h.stop().await.unwrap();

    // Crash detection + recovery latency
    let mut crash_h = sup
        .launch(
            "crash-bench",
            make_spec(vec![
                "--mode".into(),
                "crash-on-read".into(),
                "--connector-id".into(),
                "bench-conn".into(),
            ]),
        )
        .await
        .unwrap();
    let ct0 = Instant::now();
    let _ = crash_h
        .client
        .as_mut()
        .unwrap()
        .read_batch("s1", vec!["t".into()])
        .await;
    let crash_detect_ms = ct0.elapsed().as_secs_f64() * 1000.0;
    let rt0 = Instant::now();
    let _ = crash_h
        .handle_crash_and_maybe_recover(
            &sup.trust_store,
            &mut sup.downgrade_guard,
            &sup.capability_policy,
        )
        .await
        .unwrap();
    let recovery_ms = rt0.elapsed().as_secs_f64() * 1000.0;
    crash_h.stop().await.unwrap();

    // 4 Concurrent isolated connectors simultaneously
    let mut conc = Vec::new();
    for idx in 0..4 {
        let mut h = sup
            .launch(
                &format!("conc-{idx}"),
                make_spec(vec![
                    "--mode".into(),
                    "ok".into(),
                    "--connector-id".into(),
                    "bench-conn".into(),
                ]),
            )
            .await
            .unwrap();
        let r = h
            .client
            .as_mut()
            .unwrap()
            .read_batch("s1", vec!["t1".into()])
            .await
            .unwrap();
        assert_eq!(r.points.len(), 1);
        conc.push(h);
    }
    let supervisor_rss_kb = self_rss_kb();
    for mut h in conc {
        h.stop().await.unwrap();
    }

    verify_samples.sort_unstable();
    launch_samples.sort_unstable();
    ipc_us.sort_unstable();

    let report = serde_json::json!({
        "runs_cold": verify_samples.len(),
        "runs_ipc": ipc_us.len(),
        "concurrent_connectors_verified": 4,
        "verify_manifest_and_memfd_p50_us": pct(&verify_samples, 0.50),
        "verify_manifest_and_memfd_p95_us": pct(&verify_samples, 0.95),
        "cold_sandbox_launch_p50_us": pct(&launch_samples, 0.50),
        "cold_sandbox_launch_p95_us": pct(&launch_samples, 0.95),
        "ipc_uds_read10_p50_us": pct(&ipc_us, 0.50),
        "ipc_uds_read10_p95_us": pct(&ipc_us, 0.95),
        "ipc_uds_read10_p99_us": pct(&ipc_us, 0.99),
        "worker_cgroup_memory_bytes": worker_mem_bytes,
        "crash_detect_ms": crash_detect_ms,
        "crash_recovery_ms": recovery_ms,
        "supervisor_rss_kb": supervisor_rss_kb,
    });
    let out_dir = root.join("target/ci-reports");
    fs::create_dir_all(&out_dir).unwrap();
    fs::write(
        out_dir.join("stage03-bench.json"),
        serde_json::to_string_pretty(&report).unwrap(),
    )
    .unwrap();
    println!("STAGE03_BENCH={}", serde_json::to_string(&report).unwrap());
}
