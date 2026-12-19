use std::collections::BTreeSet;
use std::fs;
use std::os::fd::FromRawFd;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::net::{UnixListener, UnixStream};
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use semver::Version;
use sensifai_connector_proto::{
    AuthorizedConnectorPolicy, CONTRACT_VERSION_V1, ConnectorContractError, MANIFEST_SCHEMA_V2,
    ManifestResourceLimits, PackageMetadata, RuntimeRequirements, SIGNING_ALGO_ED25519,
    SignedConnectorPackageManifest, SigningKeyTrustStore, SupervisorCapabilityPolicy,
    TrustedKeyState, TrustedSigningKey, VerificationContext, VersionDowngradeGuard,
    verify_signed_package_manifest,
};
use sensifai_connector_runtime::linux_abi::KernelCapabilities;
use sensifai_connector_runtime::{
    BinaryVerifyOptions, ConnectorLifecycleFsm, ConnectorState, EnforcementStatus, IsolationMode,
    PrivilegedNetNsNftablesSpec, RuntimeError, load_and_verify_pinned,
    validate_uds_socket_security, verify_stream_peer_cred,
};
use sensifai_domain::CapabilityFlags;
use sha2::{Digest, Sha256};

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn default_policy_for(connector_id: &str) -> SupervisorCapabilityPolicy {
    let mut pol = SupervisorCapabilityPolicy::new();
    pol.allow_connector(
        connector_id,
        AuthorizedConnectorPolicy {
            allowed_protocol_families: BTreeSet::from(["opcua".into(), "modbus".into()]),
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
            max_pids: 64,
            max_open_files: 128,
            max_grpc_message_bytes: 2 * 1024 * 1024,
            allow_udp_dns: false,
        },
    );
    pol
}

fn build_signed_manifest(
    bin: &[u8],
    signing_key: &SigningKey,
    key_id: &str,
    version: &str,
    created: i64,
    expires: i64,
) -> SignedConnectorPackageManifest {
    let digest = hex::encode(Sha256::digest(bin));
    let mut m = SignedConnectorPackageManifest {
        manifest_schema_version: MANIFEST_SCHEMA_V2.into(),
        connector_id: "sensifai-test-conn".into(),
        connector_version: version.into(),
        platform: std::env::consts::OS.into(),
        arch: std::env::consts::ARCH.into(),
        binary_sha256: digest,
        contract_version: CONTRACT_VERSION_V1.into(),
        gateway_compat_range: ">=0.1.0-alpha.1, <0.2.0".into(),
        key_id: key_id.into(),
        signing_algorithm: SIGNING_ALGO_ED25519.into(),
        created_at_unix: created,
        expires_at_unix: expires,
        capabilities: CapabilityFlags::read_only_default(),
        resource_limits: ManifestResourceLimits::default(),
        runtime_requirements: RuntimeRequirements::default(),
        package_metadata: PackageMetadata {
            protocol_family: "opcua".into(),
            spdx_license: "Apache-2.0".into(),
            publisher: "Sensifai".into(),
            build_timestamp_unix: created,
        },
        ed25519_signature_hex: String::new(),
    };
    m.sign(signing_key).expect("sign");
    m
}

fn setup_trust(signing_key: &SigningKey, key_id: &str, now: i64) -> SigningKeyTrustStore {
    let mut ts = SigningKeyTrustStore::new();
    ts.add_key(TrustedSigningKey {
        key_id: key_id.into(),
        verifying_key: signing_key.verifying_key(),
        valid_from_unix: now - 3600,
        valid_until_unix: now + 86400,
        state: TrustedKeyState::Active,
    });
    ts
}

#[test]
fn category_a_manifest_signature_revocation_rotation_expiry_and_downgrade() {
    let now = now_unix();
    let gw_ver = Version::parse("0.1.0-alpha.1").unwrap();
    let sk1 = SigningKey::from_bytes(&[11u8; 32]);
    let sk2 = SigningKey::from_bytes(&[22u8; 32]);
    let bin = b"\x7fELF-fake-test-binary".to_vec();
    let policy = default_policy_for("sensifai-test-conn");
    let ctx = VerificationContext {
        gateway_version: &gw_ver,
        target_platform: std::env::consts::OS,
        target_arch: std::env::consts::ARCH,
        now_unix: now,
    };

    // 1. Valid manifest passes
    let m_ok = build_signed_manifest(&bin, &sk1, "key-v1", "0.2.0", now - 60, now + 3600);
    let mut trust = setup_trust(&sk1, "key-v1", now);
    let mut dg = VersionDowngradeGuard::new();
    verify_signed_package_manifest(&m_ok, &bin, &trust, &mut dg, &policy, &ctx)
        .expect("valid signed v0.2.0 must pass");

    // 2. Downgrade rejected (v0.1.0 < recorded v0.2.0)
    let m_old = build_signed_manifest(&bin, &sk1, "key-v1", "0.1.0", now - 60, now + 3600);
    let err =
        verify_signed_package_manifest(&m_old, &bin, &trust, &mut dg, &policy, &ctx).unwrap_err();
    assert!(matches!(
        err,
        ConnectorContractError::DowngradeRejected { .. }
    ));

    // 3. Invalid signature rejected
    let mut m_bad_sig = m_ok.clone();
    m_bad_sig.ed25519_signature_hex = "00".repeat(64);
    assert!(matches!(
        verify_signed_package_manifest(&m_bad_sig, &bin, &trust, &mut dg, &policy, &ctx)
            .unwrap_err(),
        ConnectorContractError::InvalidManifestSignature(_)
    ));

    // 4. Modified manifest field post-sign breaks canonical signature
    let mut m_tampered = m_ok.clone();
    m_tampered.expires_at_unix += 100;
    assert!(matches!(
        verify_signed_package_manifest(&m_tampered, &bin, &trust, &mut dg, &policy, &ctx)
            .unwrap_err(),
        ConnectorContractError::InvalidManifestSignature(_)
    ));

    // 5. Modified binary rejected
    let mut bin_tampered = bin.clone();
    bin_tampered[5] ^= 0xff;
    assert!(matches!(
        verify_signed_package_manifest(&m_ok, &bin_tampered, &trust, &mut dg, &policy, &ctx)
            .unwrap_err(),
        ConnectorContractError::BinaryDigestMismatch { .. }
    ));

    // 6. Unknown signing key rejected
    let m_unk = build_signed_manifest(&bin, &sk2, "unknown-key", "0.2.0", now - 60, now + 3600);
    assert!(matches!(
        verify_signed_package_manifest(&m_unk, &bin, &trust, &mut dg, &policy, &ctx).unwrap_err(),
        ConnectorContractError::UnknownSigningKey(_)
    ));

    // 7. Expired manifest rejected
    let m_exp = build_signed_manifest(&bin, &sk1, "key-v1", "0.2.0", now - 7200, now - 10);
    assert!(matches!(
        verify_signed_package_manifest(&m_exp, &bin, &trust, &mut dg, &policy, &ctx).unwrap_err(),
        ConnectorContractError::ExpiredManifest(_)
    ));

    // 8. Key rotation: grace allows key-v1 before retirement, key-v2 active
    trust
        .rotate_key(
            "key-v1",
            now + 120,
            TrustedSigningKey {
                key_id: "key-v2".into(),
                verifying_key: sk2.verifying_key(),
                valid_from_unix: now - 10,
                valid_until_unix: now + 86400,
                state: TrustedKeyState::Active,
            },
        )
        .unwrap();
    let m_v2 = build_signed_manifest(&bin, &sk2, "key-v2", "0.2.0", now - 10, now + 3600);
    verify_signed_package_manifest(&m_v2, &bin, &trust, &mut dg, &policy, &ctx)
        .expect("rotated active key-v2 must verify");
    let ctx_after_grace = VerificationContext {
        now_unix: now + 300,
        ..ctx
    };
    assert!(matches!(
        verify_signed_package_manifest(&m_ok, &bin, &trust, &mut dg, &policy, &ctx_after_grace)
            .unwrap_err(),
        ConnectorContractError::ExpiredSigningKey(_)
    ));

    // 9. Revoked key rejected immediately
    trust.revoke_key("key-v2", now, "compromised key drill");
    assert!(matches!(
        verify_signed_package_manifest(&m_v2, &bin, &trust, &mut dg, &policy, &ctx).unwrap_err(),
        ConnectorContractError::RevokedSigningKey(_)
    ));

    // 10. Structural write & unapproved capability escalation rejected even when properly signed!
    let trust2 = setup_trust(&sk2, "key-v2", now);
    let mut m_write = build_signed_manifest(&bin, &sk2, "key-v2", "0.3.0", now - 10, now + 3600);
    m_write.capabilities.supports_controlled_write = true;
    m_write.sign(&sk2).unwrap();
    assert!(matches!(
        verify_signed_package_manifest(&m_write, &bin, &trust2, &mut dg, &policy, &ctx)
            .unwrap_err(),
        ConnectorContractError::WriteCapabilityForbidden(_)
    ));

    let mut m_alarm = build_signed_manifest(&bin, &sk2, "key-v2", "0.3.0", now - 10, now + 3600);
    m_alarm.capabilities.supports_alarms = true;
    m_alarm.sign(&sk2).unwrap();
    assert!(matches!(
        verify_signed_package_manifest(&m_alarm, &bin, &trust2, &mut dg, &policy, &ctx)
            .unwrap_err(),
        ConnectorContractError::UnauthorizedCapability(_)
    ));
}

#[test]
fn category_a_toctou_symlink_traversal_and_sealed_memfd_defense() {
    let dir = tempfile::Builder::new()
        .prefix("sensifai-toctou-")
        .tempdir()
        .unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();

    let bin_path = dir.path().join("conn-bin");
    let valid_bytes = b"\x7fELF-authentic-verified-binary-payload-v1".to_vec();
    fs::write(&bin_path, &valid_bytes).unwrap();
    fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o700)).unwrap();

    let now = now_unix();
    let sk = SigningKey::from_bytes(&[33u8; 32]);
    let manifest = build_signed_manifest(&valid_bytes, &sk, "k1", "0.1.0", now - 60, now + 3600);
    let trust = setup_trust(&sk, "k1", now);
    let policy = default_policy_for("sensifai-test-conn");
    let mut dg = VersionDowngradeGuard::new();
    let opts = BinaryVerifyOptions {
        trusted_root: Some(dir.path().to_path_buf()),
        now_unix: now,
        ..Default::default()
    };

    // 1. Sealed memfd preserves verified bytes even if attacker mutates disk file immediately after verify!
    let pinned = load_and_verify_pinned(&bin_path, &manifest, &trust, &mut dg, &policy, &opts)
        .expect("verified pinned executable");
    fs::write(&bin_path, b"#!/bin/sh\necho EVIL_SWAP\n").unwrap();
    // Sealed memfd rejects writes even from same process!
    let mut mem_f = std::mem::ManuallyDrop::new(unsafe {
        std::fs::File::from_raw_fd(std::os::fd::AsRawFd::as_raw_fd(&pinned.sealed_memfd))
    });
    use std::io::{Read, Seek, SeekFrom, Write};
    assert!(
        mem_f.write_all(b"tamper").is_err(),
        "F_SEAL_WRITE must deny mutation"
    );
    mem_f.seek(SeekFrom::Start(0)).unwrap();
    let mut sealed_contents = Vec::new();
    mem_f.read_to_end(&mut sealed_contents).unwrap();
    assert_eq!(
        sealed_contents, valid_bytes,
        "sealed memfd immune to disk swap"
    );

    // 2. Subsequent load catches disk tamper
    assert!(load_and_verify_pinned(&bin_path, &manifest, &trust, &mut dg, &policy, &opts).is_err());

    // 3. Symlink substitution rejected via lstat / O_NOFOLLOW
    let sym_path = dir.path().join("conn-sym");
    symlink(&bin_path, &sym_path).unwrap();
    assert!(matches!(
        load_and_verify_pinned(&sym_path, &manifest, &trust, &mut dg, &policy, &opts).unwrap_err(),
        RuntimeError::SymlinkDetected(_)
    ));

    // 4. Path traversal rejected
    let trav = dir
        .path()
        .join("..")
        .join(dir.path().file_name().unwrap())
        .join("conn-bin");
    assert!(matches!(
        load_and_verify_pinned(&trav, &manifest, &trust, &mut dg, &policy, &opts).unwrap_err(),
        RuntimeError::InsecurePathPermissions { .. }
    ));

    // 5. World-writable file rejected
    fs::write(&bin_path, &valid_bytes).unwrap();
    fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o777)).unwrap();
    assert!(matches!(
        load_and_verify_pinned(&bin_path, &manifest, &trust, &mut dg, &policy, &opts).unwrap_err(),
        RuntimeError::InsecurePathPermissions { .. }
    ));
}

#[test]
fn category_b_and_c_fail_closed_mandatory_isolation_and_nftables_policy() {
    // Simulated host missing Landlock net support (< ABI v4) MUST reject launch under ProductionMandatory
    let degraded = KernelCapabilities {
        landlock_abi: 2,
        seccomp_filter_supported: true,
        bwrap_path: Some("/usr/bin/bwrap".into()),
        cgroup_v2_delegated_dir: Some("/tmp".into()),
        cgroup_controllers: vec!["cpu".into(), "memory".into(), "pids".into()],
        has_cap_net_admin: false,
        apparmor_restrict_userns: true,
    };
    let err =
        EnforcementStatus::evaluate(IsolationMode::ProductionMandatory, &degraded, 0).unwrap_err();
    assert!(matches!(err, RuntimeError::IsolationUnavailable(_)));

    // Simulated missing cgroup pids controller MUST reject launch under ProductionMandatory
    let no_pids = KernelCapabilities {
        landlock_abi: 8,
        seccomp_filter_supported: true,
        bwrap_path: Some("/usr/bin/bwrap".into()),
        cgroup_v2_delegated_dir: Some("/tmp".into()),
        cgroup_controllers: vec!["cpu".into(), "memory".into()],
        has_cap_net_admin: false,
        apparmor_restrict_userns: true,
    };
    assert!(matches!(
        EnforcementStatus::evaluate(IsolationMode::ProductionMandatory, &no_pids, 0).unwrap_err(),
        RuntimeError::IsolationUnavailable(_)
    ));

    // Privileged netns + nftables policy spec validates default-drop posture
    let nft = PrivilegedNetNsNftablesSpec {
        netns_name: "zone-a".into(),
        allowed_destinations: vec!["10.20.30.40:4840".parse().unwrap()],
    }
    .render_nft_ruleset();
    assert!(nft.contains("policy drop;"));
    assert!(nft.contains("ip daddr 10.20.30.40 tcp dport 4840 accept;"));
}

#[test]
fn category_d_and_fsm_uds_peercred_and_lifecycle_transitions() {
    // 1. State machine invariants
    let mut fsm = ConnectorLifecycleFsm::new("c1");
    assert_eq!(fsm.state(), ConnectorState::Discovered);
    assert!(
        fsm.transition(ConnectorState::Running, 1, "illegal shortcut")
            .is_err()
    );
    fsm.transition(ConnectorState::Verified, 2, "verified")
        .unwrap();
    fsm.transition(ConnectorState::Authorized, 3, "authorized")
        .unwrap();
    fsm.transition(ConnectorState::Starting, 4, "starting")
        .unwrap();
    fsm.transition(ConnectorState::Running, 5, "running")
        .unwrap();
    fsm.transition(ConnectorState::Crashed, 6, "crashed")
        .unwrap();
    fsm.transition(ConnectorState::Quarantined, 7, "crash loop")
        .unwrap();
    assert!(
        fsm.transition(ConnectorState::Running, 8, "bypass quarantine")
            .is_err()
    );
    fsm.transition(ConnectorState::Stopped, 9, "admin cleared")
        .unwrap();

    // 2. UDS permissions (0666 rejected, symlink socket rejected) + SO_PEERCRED UID rejection
    let dir = tempfile::Builder::new()
        .prefix("sensifai-uds-")
        .tempdir()
        .unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let sock = dir.path().join("test.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    fs::set_permissions(&sock, fs::Permissions::from_mode(0o666)).unwrap();
    let uid = unsafe { libc::geteuid() };
    let gid = unsafe { libc::getgid() };
    assert!(validate_uds_socket_security(&sock, uid).is_err());

    fs::set_permissions(&sock, fs::Permissions::from_mode(0o600)).unwrap();
    validate_uds_socket_security(&sock, uid).unwrap();

    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let _client = UnixStream::connect(&sock).unwrap();
        let (std_srv, _) = listener.accept().unwrap();
        std_srv.set_nonblocking(true).unwrap();
        let tokio_srv = tokio::net::UnixStream::from_std(std_srv).unwrap();
        // Mismatched UID must fail closed
        let bad_uid = uid.saturating_add(1234);
        assert!(matches!(
            verify_stream_peer_cred(&tokio_srv, bad_uid, gid, None).unwrap_err(),
            RuntimeError::PeerVerificationFailed(_)
        ));
        verify_stream_peer_cred(&tokio_srv, uid, gid, None).expect("same UID matches");
    });

    // Symlink socket rejected
    let sym_sock = dir.path().join("hijack.sock");
    symlink(&sock, &sym_sock).unwrap();
    assert!(matches!(
        validate_uds_socket_security(&sym_sock, uid).unwrap_err(),
        RuntimeError::SymlinkDetected(_)
    ));
}
