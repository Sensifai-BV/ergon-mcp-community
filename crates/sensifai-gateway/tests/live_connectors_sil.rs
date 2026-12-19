//! Tier 3: the gateway with a real, signed, sandboxed Modbus connector against the Docker SIL
//! simulator. Run through `scripts/ci/run-sandbox-and-sil-tests.sh --with-docker`.

mod support;

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use serde_json::json;

use sensifai_application::{
    AuthMechanism, AuthenticationContext, InMemoryAuditLedger, LocalOfflineIdentityProvider,
    WritePathDisabled,
};
use sensifai_connector_proto::{
    CONTRACT_VERSION_V1, MANIFEST_SCHEMA_V2, ManifestResourceLimits, PackageMetadata,
    RuntimeRequirements, SIGNING_ALGO_ED25519, SignedConnectorPackageManifest,
};
use sensifai_domain::{AssetPath, CapabilityFlags, PermissionSet, SiteId, TenantId};
use sensifai_gateway::live::{self, LiveConnectorsConfig};
use sensifai_gateway::{
    Gateway, GatewayDeps, GatewayOptions, SiteModel, SiteModelConfig, SystemClock,
};

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn target_bin(name: &str) -> PathBuf {
    let p = std::env::current_exe()
        .unwrap()
        .parent()
        .and_then(|d| d.parent())
        .unwrap()
        .join(name);
    assert!(
        p.is_file(),
        "missing {} (build it with the same profile first)",
        p.display()
    );
    p
}

#[tokio::test]
#[ignore = "tier 3: needs the Docker SIL simulator and sandbox privileges"]
async fn gateway_reads_through_a_signed_sandboxed_modbus_connector_and_survives_a_crash() {
    assert_eq!(
        std::env::var("SENSIFAI_RUN_SIL_DOCKER").as_deref(),
        Ok("1"),
        "set SENSIFAI_RUN_SIL_DOCKER=1 and start the SIL simulator"
    );
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap();
    let maps_dir = root.join("connectors/modbus/maps");
    let work = std::env::temp_dir().join(format!("ergon-live-sil-{}", std::process::id()));
    let package = work.join("package");
    std::fs::create_dir_all(&package).unwrap();
    for d in [&work, &package] {
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    // Package: binary + manifest signed with a test key.
    let bin = package.join("sensifai-modbus-tcp.bin");
    std::fs::copy(target_bin("sensifai-connector-modbus"), &bin).unwrap();
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o700)).unwrap();
    let key = SigningKey::from_bytes(&[91u8; 32]);
    let now = now_unix();
    let mut manifest = SignedConnectorPackageManifest {
        manifest_schema_version: MANIFEST_SCHEMA_V2.into(),
        connector_id: "sensifai-modbus-tcp".into(),
        connector_version: "0.1.0-alpha.1".into(),
        platform: std::env::consts::OS.into(),
        arch: std::env::consts::ARCH.into(),
        binary_sha256: String::new(),
        contract_version: CONTRACT_VERSION_V1.into(),
        gateway_compat_range: ">=0.1.0-alpha.1, <0.2.0".into(),
        key_id: "ergon-sil-key".into(),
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
            spdx_license: "BUSL-1.1".into(),
            publisher: "Sensifai".into(),
            build_timestamp_unix: now - 60,
        },
        ed25519_signature_hex: String::new(),
    };
    live::sign_manifest(&mut manifest, &bin, &key).unwrap();
    std::fs::write(
        package.join("modbus.manifest.json"),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();

    let cfg: LiveConnectorsConfig = serde_json::from_value(json!({
        "runtime_dir": work.join("runtime"),
        "sandbox_exec": target_bin("sensifai-sandbox-exec"),
        "trusted_keys": [{"key_id": "ergon-sil-key",
                          "public_key_hex": hex_pub(&key),
                          "valid_from_unix": now - 3600, "valid_until_unix": now + 86400}],
        "connectors": [{
            "instance_id": "sil-modbus-1", "source_id": "sil-modbus",
            "package_dir": package, "binary": "sensifai-modbus-tcp.bin", "manifest": "modbus.manifest.json",
            "allowed_protocol_families": ["modbus"],
            "endpoints": [{"endpoint_id": "sil-modbus", "target_addr": "127.0.0.1:15020",
                           "local_sandbox_port": 15020, "protocol_name": "modbus",
                           "guard": "ModbusTcpReadOnly"}],
            "args": ["--modbus-addr", "127.0.0.1:15020",
                     "--map-yaml", maps_dir.join("sil-reference-profile.yaml"),
                     "--source-id", "sil-modbus", "--tenant-id", "sil-tenant"],
            "ro_paths": [maps_dir],
            "isolation_mode": "ProductionMandatory"
        }]
    }))
    .unwrap();

    let model = SiteModel::new(
        serde_json::from_value::<SiteModelConfig>(json!({
            "tenant": "sil-tenant", "site": "sil-site",
            "assets": [{"path": "sil/modbus/reference", "source_id": "sil-modbus",
                        "tags": [{"id": "float_abcd_degC", "unit": "degC"}]}]
        }))
        .unwrap(),
    )
    .unwrap();
    let tenant = TenantId::new("sil-tenant").unwrap();
    let connectors = live::launch_all(
        &cfg,
        &model.sources(),
        tenant.clone(),
        Arc::new(InMemoryAuditLedger::default()),
    )
    .await
    .expect("signed connector launches in the sandbox");

    let principal = AuthenticationContext {
        caller_sub: "sil-agent".into(),
        mechanism: AuthMechanism::LocalOfflineRbac,
        tenant_id: tenant.clone(),
        allowed_site: "sil-site".into(),
        roles: vec![],
    };
    let gateway = Gateway::new(
        model,
        PermissionSet::read_only_default(
            tenant,
            SiteId::new("sil-site").unwrap(),
            AssetPath::parse("sil").unwrap(),
        )
        .unwrap(),
        GatewayDeps {
            identity: Arc::new(LocalOfflineIdentityProvider::new(
                [("sil-agent-token-0123456789".to_string(), principal)].into(),
            )),
            audit: Arc::new(InMemoryAuditLedger::default()),
            actuator: Arc::new(WritePathDisabled),
            clock: Arc::new(SystemClock),
            connectors: connectors.iter().map(|c| c.clone() as _).collect(),
        },
        GatewayOptions::default(),
    );
    let agent = gateway
        .authenticate("sil-agent-token-0123456789")
        .await
        .unwrap();
    let read = || async {
        gateway
            .call_tool(
                &agent,
                "read_tags",
                Some(json!({"asset_path": "sil/modbus/reference", "tags": ["float_abcd_degC"]})),
            )
            .await
            .unwrap()
    };

    let first = read().await;
    assert_eq!(first["values"][0]["quality"], "Good", "{first}");
    let v = first["values"][0]["value"]["F64"]
        .as_f64()
        .expect("f64 value");
    assert!((v - 123.456).abs() < 1e-3, "{v}");

    // Kill the sandboxed worker: the next reads must recover through a verified relaunch.
    let pid = connectors[0].child_pid().await.expect("worker pid");
    std::process::Command::new("kill")
        .args(["-9", &pid.to_string()])
        .status()
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut recovered = false;
    for _ in 0..20 {
        let r = read().await;
        if r["values"][0]["quality"] == "Good" {
            recovered = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    assert!(recovered, "connector did not recover after a crash");
    assert_ne!(connectors[0].child_pid().await, Some(pid));

    for c in &connectors {
        c.stop().await;
    }
    let _ = std::fs::remove_dir_all(&work);
}

fn hex_pub(key: &SigningKey) -> String {
    key.verifying_key()
        .to_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
