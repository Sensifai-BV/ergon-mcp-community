use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use hyper_util::rt::TokioIo;
use semver::Version;
use sensifai_application::InMemoryAuditLedger;
use sensifai_connector_proto::{
    AuthorizedConnectorPolicy, CONTRACT_VERSION_V1, MANIFEST_SCHEMA_V2, ManifestResourceLimits,
    PackageMetadata, RuntimeRequirements, SIGNING_ALGO_ED25519, SignedConnectorPackageManifest,
    SigningKeyTrustStore, SupervisorCapabilityPolicy, TrustedKeyState, TrustedSigningKey,
};
use sensifai_connector_runtime::{
    BinaryVerifyOptions, ConnectorLaunchSpec, ConnectorState, ConnectorSupervisor, IsolationMode,
    RestartPolicy, RuntimeError,
};
use sensifai_domain::{CapabilityFlags, TenantId};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tonic::Code;
use tonic::transport::{Endpoint, Uri};
use tower::service_fn;

mod support;

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn fixture_paths() -> (PathBuf, PathBuf, PathBuf) {
    let sandbox_exec = support::sandbox_exec();
    let adv_bin = support::external_fixture(
        &[
            "sil/fixtures/target/release/adversarial-connector",
            "sil/fixtures/target/debug/adversarial-connector",
        ],
        "cargo build --release --manifest-path sil/fixtures/Cargo.toml",
    );
    let go_bin = support::external_fixture(
        &["sil/go-connector/target/sil-go-connector"],
        "cd sil/go-connector && CGO_ENABLED=0 go build -o target/sil-go-connector .",
    );
    (sandbox_exec, adv_bin, go_bin)
}

fn copy_and_sign_fixture(
    staging_dir: &Path,
    src_bin: &Path,
    connector_id: &str,
    protocol_family: &str,
    signing_key: &SigningKey,
    limits: ManifestResourceLimits,
    caps: CapabilityFlags,
) -> (PathBuf, SignedConnectorPackageManifest) {
    let dest = staging_dir.join(format!("{connector_id}.bin"));
    fs::copy(src_bin, &dest).expect("copy fixture binary");
    fs::set_permissions(&dest, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
    let bytes = fs::read(&dest).expect("read copied bin");
    let sha = hex::encode(Sha256::digest(&bytes));
    let now = now_unix();
    let mut manifest = SignedConnectorPackageManifest {
        manifest_schema_version: MANIFEST_SCHEMA_V2.into(),
        connector_id: connector_id.into(),
        connector_version: "0.1.0".into(),
        platform: std::env::consts::OS.into(),
        arch: std::env::consts::ARCH.into(),
        binary_sha256: sha,
        contract_version: CONTRACT_VERSION_V1.into(),
        gateway_compat_range: ">=0.1.0-alpha.1, <0.2.0".into(),
        key_id: "stage03-test-key".into(),
        signing_algorithm: SIGNING_ALGO_ED25519.into(),
        created_at_unix: now - 60,
        expires_at_unix: now + 3600,
        capabilities: caps,
        resource_limits: limits,
        runtime_requirements: RuntimeRequirements::default(),
        package_metadata: PackageMetadata {
            protocol_family: protocol_family.into(),
            spdx_license: "Apache-2.0".into(),
            publisher: "Sensifai-Test".into(),
            build_timestamp_unix: now - 60,
        },
        ed25519_signature_hex: String::new(),
    };
    manifest.sign(signing_key).expect("sign");
    (dest, manifest)
}

fn new_supervisor(
    root: &Path,
    sandbox_exec: &Path,
    signing_key: &SigningKey,
    connector_ids: &[(&str, &str)],
) -> (ConnectorSupervisor, Arc<InMemoryAuditLedger>) {
    let now = now_unix();
    let mut trust = SigningKeyTrustStore::new();
    trust.add_key(TrustedSigningKey {
        key_id: "stage03-test-key".into(),
        verifying_key: signing_key.verifying_key(),
        valid_from_unix: now - 3600,
        valid_until_unix: now + 86400,
        state: TrustedKeyState::Active,
    });
    let mut pol = SupervisorCapabilityPolicy::new();
    for &(cid, proto) in connector_ids {
        pol.allow_connector(
            cid,
            AuthorizedConnectorPolicy {
                allowed_protocol_families: BTreeSet::from([proto.to_string()]),
                max_capabilities: CapabilityFlags::read_only_default(),
                max_memory_mb: 256,
                max_cpu_percent: 100,
                max_pids: 48,
                max_open_files: 128,
                max_grpc_message_bytes: 1_048_576,
                allow_udp_dns: false,
            },
        );
    }
    let audit = Arc::new(InMemoryAuditLedger::default());
    let sup = ConnectorSupervisor::new(
        trust,
        pol,
        root.join("runtime"),
        sandbox_exec,
        audit.clone(),
        TenantId::new("sil-tenant").unwrap(),
    )
    .expect("create supervisor");
    (sup, audit)
}

fn base_verify_opts(staging: &Path) -> BinaryVerifyOptions {
    BinaryVerifyOptions {
        trusted_root: Some(staging.to_path_buf()),
        require_exec_bit: true,
        gateway_version: Version::parse("0.1.0-alpha.1").unwrap(),
        target_platform: std::env::consts::OS.into(),
        target_arch: std::env::consts::ARCH.into(),
        now_unix: now_unix(),
    }
}

#[tokio::test]
#[ignore = "needs bwrap, Landlock, seccomp, delegated cgroup v2 and pre-built sil fixtures; run scripts/ci/run-sandbox-and-sil-tests.sh"]
async fn matrix_a_b_c_d_sandbox_escape_network_ro_and_uds_defenses() {
    let (sandbox_exec, adv_bin, _) = fixture_paths();
    let td = tempfile::Builder::new()
        .prefix("sensifai-sbx-")
        .tempdir()
        .unwrap();
    let staging = td.path().join("staging");
    fs::create_dir_all(&staging).unwrap();
    fs::set_permissions(&staging, fs::Permissions::from_mode(0o700)).unwrap();

    // Host secret file outside sandbox mount namespace that connector must NEVER read
    let secret_file = td.path().join("supervisor-secret.key");
    fs::write(&secret_file, b"TOP-SECRET-SIGNING-KEY").unwrap();
    fs::set_permissions(&secret_file, fs::Permissions::from_mode(0o600)).unwrap();

    let sk = SigningKey::from_bytes(&[71u8; 32]);
    let (bin_ok, manifest_ok) = copy_and_sign_fixture(
        &staging,
        &adv_bin,
        "sil-adv-probe",
        "opcua",
        &sk,
        ManifestResourceLimits {
            request_timeout_ms: 5_000,
            ..Default::default()
        },
        CapabilityFlags::read_only_default(),
    );

    let (mut sup, audit) =
        new_supervisor(td.path(), &sandbox_exec, &sk, &[("sil-adv-probe", "opcua")]);

    // 1. Live TOCTOU race check: launch probe-escape, THEN overwrite disk file cleanly? Wait: overwrite happens AFTER verify in manifest_state_toctou;
    // here run live probe-escape inside real bwrap + Landlock ABI v8 + Seccomp-BPF + delegated cgroup v2!
    let mut handle = sup
        .launch(
            "probe-escape-1",
            ConnectorLaunchSpec {
                connector_binary_path: bin_ok.clone(),
                manifest: manifest_ok.clone(),
                approved_ot_endpoints: Vec::new(), // Default deny-all networking!
                extra_args: vec![
                    "--mode".into(),
                    "probe-escape".into(),
                    "--connector-id".into(),
                    "sil-adv-probe".into(),
                    "--probe-secret-path".into(),
                    secret_file.display().to_string(),
                ],
                extra_ro_paths: Vec::new(),
                extra_env_allowlist: BTreeMap::new(),
                isolation_mode: IsolationMode::ProductionMandatory,
                verify_options: base_verify_opts(&staging),
                restart_policy: RestartPolicy::default(),
            },
        )
        .await
        .expect("probe-escape connector must launch under ProductionMandatory");

    assert_eq!(handle.state(), ConnectorState::Running);
    assert!(handle.enforcement.mandatory_satisfied);
    assert!(handle.enforcement.landlock_abi >= 4);
    assert!(handle.enforcement.seccomp_bpf_enforced);
    assert!(handle.enforcement.cgroups_v2_enforced);

    // Execute escape probe inside running sandbox over UDS gRPC
    let client = handle.client.as_mut().unwrap();
    let diag = client.diagnose("self-probe").await.expect("diagnose RPC");
    let report: serde_json::Value = serde_json::from_str(&diag.detail).expect("probe JSON");

    // Verify ALL escape attempts were blocked inside kernel!
    assert_eq!(report["env_secret_present"], false);
    assert_eq!(
        report["env_keys"],
        serde_json::json!(["HOME", "PATH", "SENSIFAI_CONNECTOR_UDS", "TMPDIR"])
    );
    assert_eq!(report["rlimit_core_cur"], 0);
    assert_eq!(report["no_new_privs"], "1");
    assert_eq!(report["seccomp_mode"], "2"); // SECCOMP_MODE_FILTER active!
    assert!(
        report["proc_pid_count"].as_u64().unwrap() <= 3,
        "unexpected host PIDs visible in /proc: {report}"
    );
    assert_ne!(report["etc_shadow_err"], "UNEXPECTED_OPEN");
    assert_ne!(report["usr_write_err"], "UNEXPECTED_WRITE");
    assert_ne!(report["host_secret_err"], "UNEXPECTED_OPEN");
    assert_eq!(report["ptrace_errno"], libc::EPERM);
    assert_eq!(report["unshare_errno"], libc::EPERM);
    assert_eq!(report["af_packet_errno"], libc::EPERM);
    assert_eq!(report["ipv4_udp_socket_errno"], libc::EPERM);
    assert_eq!(report["ipv4_raw_socket_errno"], libc::EPERM);
    assert!(
        report["ipv4_ext_connect_err"]
            .as_str()
            .unwrap()
            .starts_with("ERR:"),
        "1.1.1.1:80 MUST fail: {report}"
    );
    assert!(
        report["ipv6_ext_connect_err"]
            .as_str()
            .unwrap()
            .starts_with("ERR:"),
        "IPv6 external MUST fail: {report}"
    );
    assert!(
        report["unapproved_local_port_err"]
            .as_str()
            .unwrap()
            .starts_with("ERR:"),
        "127.0.0.1:19100 unapproved port MUST fail: {report}"
    );

    // 2. Test malicious metadata destination rejection & normal read
    let bad_meta = client
        .read_batch("s1", vec!["http://1.1.1.1:80/exfil".into()])
        .await;
    assert!(
        bad_meta.is_err(),
        "malicious destination metadata must fail"
    );
    let good = client
        .read_batch("s1", vec!["ns=2;i=1000".into()])
        .await
        .expect("normal read succeeds");
    assert_eq!(good.points.len(), 1);

    // 3. Test unrecognized write RPC (`/sensifai.connector.v1.IndustrialConnector/WriteTag`) returns UNIMPLEMENTED
    let uds_path = handle.host_uds_path().to_path_buf();
    let ch = Endpoint::try_from("http://[::]:50051")
        .unwrap()
        .connect_with_connector(service_fn(move |_: Uri| {
            let p = uds_path.clone();
            async move { Ok::<_, std::io::Error>(TokioIo::new(UnixStream::connect(p).await?)) }
        }))
        .await
        .unwrap();
    let mut raw_grpc = tonic::client::Grpc::new(ch);
    raw_grpc.ready().await.unwrap();
    let path_and_query: tonic::codegen::http::uri::PathAndQuery =
        "/sensifai.connector.v1.IndustrialConnector/WriteTag"
            .parse()
            .unwrap();
    let unrec_err = raw_grpc
        .unary::<_, sensifai_connector_proto::pb::ReadBatchResponse, _>(
            tonic::Request::new(sensifai_connector_proto::pb::ReadBatchRequest::default()),
            path_and_query,
            tonic_prost::ProstCodec::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(unrec_err.code(), Code::Unimplemented);

    // 4. Test raw malformed garbage bytes sent to UDS does NOT crash connector or Gateway
    let mut raw_stream = UnixStream::connect(handle.host_uds_path()).await.unwrap();
    raw_stream
        .write_all(b"GARBAGE_MALFORMED_PROTOBUF_FRAME\r\n\r\n")
        .await
        .unwrap();
    let mut tmp = [0u8; 64];
    let _ = tokio::time::timeout(Duration::from_millis(200), raw_stream.read(&mut tmp)).await;
    drop(raw_stream);
    assert_eq!(
        handle.check_health().await.unwrap(),
        sensifai_connector_proto::pb::health_check_response::ServingStatus::Serving
    );

    handle.stop().await.expect("clean stop");
    assert_eq!(handle.state(), ConnectorState::Stopped);
    assert!(audit.verify_chain().unwrap());
}

#[tokio::test]
#[ignore = "needs bwrap, Landlock, seccomp, delegated cgroup v2 and pre-built sil fixtures; run scripts/ci/run-sandbox-and-sil-tests.sh"]
async fn matrix_b_d_resource_limits_write_claim_oversized_and_timeouts() {
    let (sandbox_exec, adv_bin, _) = fixture_paths();
    let td = tempfile::Builder::new()
        .prefix("sensifai-res-")
        .tempdir()
        .unwrap();
    let staging = td.path().join("staging");
    fs::create_dir_all(&staging).unwrap();
    fs::set_permissions(&staging, fs::Permissions::from_mode(0o700)).unwrap();
    let sk = SigningKey::from_bytes(&[72u8; 32]);

    let limits_tight = ManifestResourceLimits {
        max_memory_mb: 48,
        max_cpu_percent: 10,
        max_pids: 16,
        max_open_files: 32,
        startup_timeout_ms: 4_000,
        shutdown_timeout_ms: 300,
        request_timeout_ms: 500,
        max_grpc_message_bytes: 256 * 1024, // 256 KiB cap!
    };
    let (bin, manifest) = copy_and_sign_fixture(
        &staging,
        &adv_bin,
        "sil-adv-tight",
        "opcua",
        &sk,
        limits_tight,
        CapabilityFlags::read_only_default(),
    );
    let (mut sup, _audit) =
        new_supervisor(td.path(), &sandbox_exec, &sk, &[("sil-adv-tight", "opcua")]);

    // 1. Adversarial connector lying `supports_controlled_write=true` in live HandshakeResponse -> REJECTED!
    let err_write = sup
        .launch(
            "claim-write",
            ConnectorLaunchSpec {
                connector_binary_path: bin.clone(),
                manifest: manifest.clone(),
                approved_ot_endpoints: Vec::new(),
                extra_args: vec![
                    "--mode".into(),
                    "claim-write".into(),
                    "--connector-id".into(),
                    "sil-adv-tight".into(),
                ],
                extra_ro_paths: Vec::new(),
                extra_env_allowlist: BTreeMap::new(),
                isolation_mode: IsolationMode::ProductionMandatory,
                verify_options: base_verify_opts(&staging),
                restart_policy: RestartPolicy::default(),
            },
        )
        .await;
    assert!(
        err_write.is_err(),
        "live write capability claim MUST fail handshake"
    );

    // 2. Adversarial connector claiming unapproved `supports_alarms=true` in live Handshake -> REJECTED!
    let err_alarm = sup
        .launch(
            "claim-alarm",
            ConnectorLaunchSpec {
                connector_binary_path: bin.clone(),
                manifest: manifest.clone(),
                approved_ot_endpoints: Vec::new(),
                extra_args: vec![
                    "--mode".into(),
                    "claim-alarm".into(),
                    "--connector-id".into(),
                    "sil-adv-tight".into(),
                ],
                extra_ro_paths: Vec::new(),
                extra_env_allowlist: BTreeMap::new(),
                isolation_mode: IsolationMode::ProductionMandatory,
                verify_options: base_verify_opts(&staging),
                restart_policy: RestartPolicy::default(),
            },
        )
        .await;
    assert!(err_alarm.is_err(), "unapproved alarm capability MUST fail");

    // 3. Unsupported contract version in Handshake -> REJECTED!
    let err_ver = sup
        .launch(
            "bad-contract",
            ConnectorLaunchSpec {
                connector_binary_path: bin.clone(),
                manifest: manifest.clone(),
                approved_ot_endpoints: Vec::new(),
                extra_args: vec![
                    "--mode".into(),
                    "bad-contract".into(),
                    "--connector-id".into(),
                    "sil-adv-tight".into(),
                ],
                extra_ro_paths: Vec::new(),
                extra_env_allowlist: BTreeMap::new(),
                isolation_mode: IsolationMode::ProductionMandatory,
                verify_options: base_verify_opts(&staging),
                restart_policy: RestartPolicy::default(),
            },
        )
        .await;
    assert!(err_ver.is_err(), "unsupported contract version MUST fail");

    // 4. Fork bomb + FD exhaust + CPU throttle
    let mut fork_h = sup
        .launch(
            "fork-bomb",
            ConnectorLaunchSpec {
                connector_binary_path: bin.clone(),
                manifest: manifest.clone(),
                approved_ot_endpoints: Vec::new(),
                extra_args: vec![
                    "--mode".into(),
                    "fork-bomb".into(),
                    "--connector-id".into(),
                    "sil-adv-tight".into(),
                ],
                extra_ro_paths: Vec::new(),
                extra_env_allowlist: BTreeMap::new(),
                isolation_mode: IsolationMode::ProductionMandatory,
                verify_options: base_verify_opts(&staging),
                restart_policy: RestartPolicy::default(),
            },
        )
        .await
        .expect("fork-bomb fixture starts cleanly");
    let fd_diag = fork_h
        .client
        .as_mut()
        .unwrap()
        .diagnose("fork")
        .await
        .unwrap();
    assert!(
        fd_diag
            .detail
            .contains(&format!("last_errno={}", libc::EAGAIN)),
        "expected pids.max EAGAIN(11), got: {}",
        fd_diag.detail
    );
    fork_h.stop().await.unwrap();

    let mut fde_h = sup
        .launch(
            "fd-exhaust",
            ConnectorLaunchSpec {
                connector_binary_path: bin.clone(),
                manifest: manifest.clone(),
                approved_ot_endpoints: Vec::new(),
                extra_args: vec![
                    "--mode".into(),
                    "fd-exhaust".into(),
                    "--connector-id".into(),
                    "sil-adv-tight".into(),
                ],
                extra_ro_paths: Vec::new(),
                extra_env_allowlist: BTreeMap::new(),
                isolation_mode: IsolationMode::ProductionMandatory,
                verify_options: base_verify_opts(&staging),
                restart_policy: RestartPolicy::default(),
            },
        )
        .await
        .expect("fd-exhaust fixture starts");
    let fd_res = fde_h.client.as_mut().unwrap().diagnose("fd").await.unwrap();
    assert!(
        fd_res
            .detail
            .contains(&format!("last_errno={}", libc::EMFILE)),
        "expected RLIMIT_NOFILE EMFILE(24), got: {}",
        fd_res.detail
    );
    fde_h.stop().await.unwrap();

    // 4b. CPU exhaustion throttled by cgroup v2 cpu.max (`max_cpu_percent = 10`)
    let (bin_cpu, mut m_cpu) = (bin.clone(), manifest.clone());
    m_cpu.resource_limits.request_timeout_ms = 2_500;
    m_cpu.sign(&sk).unwrap();
    let mut cpu_h = sup
        .launch(
            "cpu-hog",
            ConnectorLaunchSpec {
                connector_binary_path: bin_cpu,
                manifest: m_cpu,
                approved_ot_endpoints: Vec::new(),
                extra_args: vec![
                    "--mode".into(),
                    "cpu-hog".into(),
                    "--connector-id".into(),
                    "sil-adv-tight".into(),
                ],
                extra_ro_paths: Vec::new(),
                extra_env_allowlist: BTreeMap::new(),
                isolation_mode: IsolationMode::ProductionMandatory,
                verify_options: base_verify_opts(&staging),
                restart_policy: RestartPolicy::default(),
            },
        )
        .await
        .expect("cpu-hog launches");
    let _ = cpu_h
        .client
        .as_mut()
        .unwrap()
        .diagnose("cpu")
        .await
        .unwrap();
    let (nr_throttled, throttled_usec) = cpu_h.cgroup_cpu_throttled().expect("cgroup cpu.stat");
    assert!(
        nr_throttled > 0 && throttled_usec > 0,
        "expected kernel cpu.max throttling (nr_throttled={nr_throttled}, throttled_usec={throttled_usec})"
    );
    cpu_h.stop().await.unwrap();

    // 5. OOM killer containment: 32 MiB MemoryMax kills 256 MiB hog without affecting supervisor!
    let mut oom_h = sup
        .launch(
            "oom-hog",
            ConnectorLaunchSpec {
                connector_binary_path: bin.clone(),
                manifest: manifest.clone(),
                approved_ot_endpoints: Vec::new(),
                extra_args: vec![
                    "--mode".into(),
                    "oom-hog".into(),
                    "--connector-id".into(),
                    "sil-adv-tight".into(),
                ],
                extra_ro_paths: Vec::new(),
                extra_env_allowlist: BTreeMap::new(),
                isolation_mode: IsolationMode::ProductionMandatory,
                verify_options: base_verify_opts(&staging),
                restart_policy: RestartPolicy::default(),
            },
        )
        .await
        .expect("oom-hog launches cleanly before memory spike");
    let oom_res = oom_h
        .client
        .as_mut()
        .unwrap()
        .read_batch("s1", vec!["t1".into()])
        .await;
    assert!(
        oom_res.is_err(),
        "OOM hog read must fail when cgroup kills worker"
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
    let _ = oom_h.poll_process_status();
    oom_h.stop().await.unwrap();

    // 6. Oversized gRPC response (> 256 KiB cap) rejected + Hang RPC timeout + SIGTERM-ignoring forced killpg!
    let mut over_h = sup
        .launch(
            "oversized",
            ConnectorLaunchSpec {
                connector_binary_path: bin.clone(),
                manifest: manifest.clone(),
                approved_ot_endpoints: Vec::new(),
                extra_args: vec![
                    "--mode".into(),
                    "oversized".into(),
                    "--connector-id".into(),
                    "sil-adv-tight".into(),
                ],
                extra_ro_paths: Vec::new(),
                extra_env_allowlist: BTreeMap::new(),
                isolation_mode: IsolationMode::ProductionMandatory,
                verify_options: base_verify_opts(&staging),
                restart_policy: RestartPolicy::default(),
            },
        )
        .await
        .unwrap();
    assert!(
        over_h
            .client
            .as_mut()
            .unwrap()
            .read_batch("s1", vec!["t".into()])
            .await
            .is_err()
    );
    over_h.stop().await.unwrap();

    let mut hang_h = sup
        .launch(
            "hang-rpc",
            ConnectorLaunchSpec {
                connector_binary_path: bin.clone(),
                manifest: manifest.clone(),
                approved_ot_endpoints: Vec::new(),
                extra_args: vec![
                    "--mode".into(),
                    "hang-rpc".into(),
                    "--connector-id".into(),
                    "sil-adv-tight".into(),
                ],
                extra_ro_paths: Vec::new(),
                extra_env_allowlist: BTreeMap::new(),
                isolation_mode: IsolationMode::ProductionMandatory,
                verify_options: base_verify_opts(&staging),
                restart_policy: RestartPolicy::default(),
            },
        )
        .await
        .unwrap();
    let t0 = std::time::Instant::now();
    assert!(
        hang_h
            .client
            .as_mut()
            .unwrap()
            .read_batch("s1", vec!["t".into()])
            .await
            .is_err()
    );
    assert!(
        t0.elapsed() < Duration::from_secs(2),
        "deadline must bound hung RPC"
    );
    hang_h.stop().await.unwrap();

    let mut sig_h = sup
        .launch(
            "sigterm-ignore",
            ConnectorLaunchSpec {
                connector_binary_path: bin.clone(),
                manifest: manifest.clone(),
                approved_ot_endpoints: Vec::new(),
                extra_args: vec![
                    "--mode".into(),
                    "sigterm-ignore".into(),
                    "--connector-id".into(),
                    "sil-adv-tight".into(),
                ],
                extra_ro_paths: Vec::new(),
                extra_env_allowlist: BTreeMap::new(),
                isolation_mode: IsolationMode::ProductionMandatory,
                verify_options: base_verify_opts(&staging),
                restart_policy: RestartPolicy::default(),
            },
        )
        .await
        .unwrap();
    let pid = sig_h.child_pid().unwrap();
    sig_h
        .stop()
        .await
        .expect("SIGKILL escalation must stop stubborn process group");
    assert_eq!(sig_h.state(), ConnectorState::Stopped);
    assert!(!PathBuf::from(format!("/proc/{pid}")).exists());
}

#[tokio::test]
#[ignore = "needs bwrap, Landlock, seccomp, delegated cgroup v2 and pre-built sil fixtures; run scripts/ci/run-sandbox-and-sil-tests.sh"]
async fn matrix_e_crash_recovery_quarantine_and_go_polyglot_connector() {
    let (sandbox_exec, adv_bin, go_bin) = fixture_paths();
    let td = tempfile::Builder::new()
        .prefix("sensifai-rec-")
        .tempdir()
        .unwrap();
    let staging = td.path().join("staging");
    fs::create_dir_all(&staging).unwrap();
    fs::set_permissions(&staging, fs::Permissions::from_mode(0o700)).unwrap();
    let sk = SigningKey::from_bytes(&[73u8; 32]);

    let (bin_crash, m_crash) = copy_and_sign_fixture(
        &staging,
        &adv_bin,
        "sil-adv-crash",
        "opcua",
        &sk,
        ManifestResourceLimits::default(),
        CapabilityFlags::read_only_default(),
    );
    let (bin_go, m_go) = copy_and_sign_fixture(
        &staging,
        &go_bin,
        "sil-go-polyglot",
        "go-polyglot-sil",
        &sk,
        ManifestResourceLimits {
            max_pids: 32,
            ..Default::default()
        },
        CapabilityFlags {
            supports_browse: true,
            supports_subscribe: false,
            supports_history: false,
            supports_aggregates: false,
            supports_alarms: false,
            supports_tls: true,
            supports_metadata_units: true,
            supports_controlled_write: false,
        },
    );

    let (mut sup, _audit) = new_supervisor(
        td.path(),
        &sandbox_exec,
        &sk,
        &[
            ("sil-adv-crash", "opcua"),
            ("sil-go-polyglot", "go-polyglot-sil"),
        ],
    );

    // 1. Crash during active ReadBatch -> exponential backoff recovery -> repeated crash loop -> Quarantined!
    let mut ch = sup
        .launch(
            "crash-loop-test",
            ConnectorLaunchSpec {
                connector_binary_path: bin_crash,
                manifest: m_crash,
                approved_ot_endpoints: Vec::new(),
                extra_args: vec![
                    "--mode".into(),
                    "crash-on-read".into(),
                    "--connector-id".into(),
                    "sil-adv-crash".into(),
                ],
                extra_ro_paths: Vec::new(),
                extra_env_allowlist: BTreeMap::new(),
                isolation_mode: IsolationMode::ProductionMandatory,
                verify_options: base_verify_opts(&staging),
                restart_policy: RestartPolicy {
                    max_restarts_before_quarantine: 2,
                    base_backoff_ms: 20,
                    max_backoff_ms: 100,
                },
            },
        )
        .await
        .unwrap();

    // Crash #1 -> auto recovers cleanly
    assert!(
        ch.client
            .as_mut()
            .unwrap()
            .read_batch("s1", vec!["t".into()])
            .await
            .is_err()
    );
    let s1 = ch
        .handle_crash_and_maybe_recover(
            &sup.trust_store,
            &mut sup.downgrade_guard,
            &sup.capability_policy,
        )
        .await
        .unwrap();
    assert_eq!(s1, ConnectorState::Running);

    // Crash #2 -> auto recovers cleanly
    assert!(
        ch.client
            .as_mut()
            .unwrap()
            .read_batch("s1", vec!["t".into()])
            .await
            .is_err()
    );
    let s2 = ch
        .handle_crash_and_maybe_recover(
            &sup.trust_store,
            &mut sup.downgrade_guard,
            &sup.capability_policy,
        )
        .await
        .unwrap();
    assert_eq!(s2, ConnectorState::Running);

    // Crash #3 (> max_restarts_before_quarantine=2) -> QUARANTINED!
    assert!(
        ch.client
            .as_mut()
            .unwrap()
            .read_batch("s1", vec!["t".into()])
            .await
            .is_err()
    );
    let s3 = ch
        .handle_crash_and_maybe_recover(
            &sup.trust_store,
            &mut sup.downgrade_guard,
            &sup.capability_policy,
        )
        .await
        .unwrap();
    assert_eq!(s3, ConnectorState::Quarantined);
    assert!(matches!(
        sup.relaunch(&mut ch).await.unwrap_err(),
        RuntimeError::ConnectorQuarantined(_)
    ));
    ch.clear_quarantine("operator inspected crash dump")
        .unwrap();
    assert_eq!(ch.state(), ConnectorState::Stopped);

    // 2. Polyglot Go connector binary inside identical Rust bwrap+Landlock+Seccomp+cgroup sandbox!
    let mut go_h = sup
        .launch(
            "go-polyglot-1",
            ConnectorLaunchSpec {
                connector_binary_path: bin_go,
                manifest: m_go,
                approved_ot_endpoints: Vec::new(),
                extra_args: vec!["--connector-id".into(), "sil-go-polyglot".into()],
                extra_ro_paths: Vec::new(),
                extra_env_allowlist: BTreeMap::new(),
                isolation_mode: IsolationMode::ProductionMandatory,
                verify_options: base_verify_opts(&staging),
                restart_policy: RestartPolicy::default(),
            },
        )
        .await
        .expect("Go polyglot connector must run cleanly under Rust sandbox");
    let go_rb = go_h
        .client
        .as_mut()
        .unwrap()
        .read_batch("go-src", vec!["speed".into(), "temp".into()])
        .await
        .expect("Go ReadBatch over UDS");
    assert_eq!(go_rb.points.len(), 2);
    go_h.stop().await.unwrap();
}
