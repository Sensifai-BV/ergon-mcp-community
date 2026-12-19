//! Live connectors: launches the signed, sandboxed connector workers through the existing
//! `ConnectorSupervisor` and exposes each one to the gateway as a `ConnectorPort`.
//!
//! Every connector is verified before it starts (manifest signature from a trusted key,
//! binary hash, capability and resource policy) and runs in the Linux sandbox with only its
//! approved OT endpoints reachable through the egress broker. A crashed or unhealthy worker
//! is restarted with back-off and quarantined after repeated crashes; reads in between are
//! reported as `BadComm`, never as zero.
//!
//! Writes are not wired: the supervisor policy caps every connector at the read-only
//! capability set until the write path of ADR-016 exists.

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;

use sensifai_application::{AppError, AuditPort, ConnectorPort};
use sensifai_connector_proto::{
    AuthorizedConnectorPolicy, ConnectorManifest, SignedConnectorPackageManifest,
    SigningKeyTrustStore, SupervisorCapabilityPolicy, TransportProfile, TrustedKeyState,
    TrustedSigningKey,
};
use sensifai_connector_runtime::{
    ApprovedOtEndpoint, BinaryVerifyOptions, ConnectorLaunchSpec, ConnectorState,
    ConnectorSupervisor, IsolationMode, RestartPolicy, SupervisedConnector,
    SupervisedUdsConnectorAdapter,
};
use sensifai_domain::{CapabilityFlags, SourceId, TagId, TelemetrySample, TenantId};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedKeyConfig {
    pub key_id: String,
    /// Ed25519 public key, 64 hex characters.
    pub public_key_hex: String,
    pub valid_from_unix: i64,
    pub valid_until_unix: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectorResourceLimits {
    pub max_memory_mb: u64,
    pub max_cpu_percent: u32,
    pub max_pids: u32,
    pub max_open_files: u64,
    pub max_grpc_message_bytes: usize,
}

impl Default for ConnectorResourceLimits {
    fn default() -> Self {
        Self {
            max_memory_mb: 256,
            max_cpu_percent: 100,
            max_pids: 64,
            max_open_files: 128,
            max_grpc_message_bytes: 1_048_576,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiveConnectorConfig {
    /// Unique, filesystem-safe instance name.
    pub instance_id: String,
    /// Must match the `source_id` of assets in the site model.
    pub source_id: SourceId,
    /// Directory holding the binary and its signed manifest. Every path component must be
    /// owner-only writable; it is the trusted root for TOCTOU-safe verification.
    pub package_dir: PathBuf,
    /// Binary file name inside `package_dir`.
    pub binary: String,
    /// Signed manifest file name inside `package_dir`.
    pub manifest: String,
    pub allowed_protocol_families: BTreeSet<String>,
    #[serde(default)]
    pub limits: ConnectorResourceLimits,
    /// OT destinations reachable through the egress broker, with their protocol guard.
    pub endpoints: Vec<ApprovedOtEndpoint>,
    /// Connector-specific arguments (for example `--modbus-addr`, `--map-yaml`).
    #[serde(default)]
    pub args: Vec<String>,
    /// Extra read-only paths visible in the sandbox (for example the Modbus map folder).
    #[serde(default)]
    pub ro_paths: Vec<PathBuf>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    pub isolation_mode: IsolationMode,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiveConnectorsConfig {
    /// Private runtime directory (created with mode 0700).
    pub runtime_dir: PathBuf,
    /// Path to the trusted `sensifai-sandbox-exec` trampoline.
    pub sandbox_exec: PathBuf,
    pub trusted_keys: Vec<TrustedKeyConfig>,
    pub connectors: Vec<LiveConnectorConfig>,
    /// Seconds between background health checks (default 10).
    #[serde(default = "default_health_interval")]
    pub health_interval_secs: u64,
}

fn default_health_interval() -> u64 {
    10
}

fn cfg_err(msg: impl Into<String>) -> AppError {
    AppError::InvalidConfiguration(msg.into())
}

pub fn parse_public_key(hex_str: &str) -> Result<VerifyingKey, AppError> {
    let bytes: [u8; 32] = hex::decode(hex_str.trim())
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| cfg_err("public_key_hex must be 64 hex characters"))?;
    VerifyingKey::from_bytes(&bytes).map_err(|e| cfg_err(format!("invalid public key: {e}")))
}

/// Reads a 32-byte Ed25519 seed stored as 64 hex characters in a file only its owner can read.
pub fn load_signing_key(path: &Path) -> Result<SigningKey, AppError> {
    let meta = std::fs::metadata(path).map_err(|e| cfg_err(format!("{}: {e}", path.display())))?;
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(cfg_err(format!(
            "{}: signing key must not be readable by group or others (chmod 600)",
            path.display()
        )));
    }
    let text = std::fs::read_to_string(path).map_err(|e| cfg_err(e.to_string()))?;
    let seed: [u8; 32] = hex::decode(text.trim())
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| cfg_err("signing key file must hold 64 hex characters"))?;
    Ok(SigningKey::from_bytes(&seed))
}

/// Fills `binary_sha256` from the binary on disk and signs the manifest.
pub fn sign_manifest(
    manifest: &mut SignedConnectorPackageManifest,
    binary: &Path,
    key: &SigningKey,
) -> Result<(), AppError> {
    let bytes = std::fs::read(binary).map_err(|e| cfg_err(format!("{}: {e}", binary.display())))?;
    manifest.binary_sha256 = hex::encode(Sha256::digest(&bytes));
    manifest.ed25519_signature_hex.clear();
    manifest.sign(key).map_err(AppError::from)
}

/// Structural checks done before anything is launched.
pub fn validate(
    cfg: &LiveConnectorsConfig,
    site_sources: &BTreeSet<SourceId>,
) -> Result<(), AppError> {
    if cfg.trusted_keys.is_empty() {
        return Err(cfg_err("at least one trusted signing key is required"));
    }
    let mut ids = BTreeSet::new();
    let mut sources = BTreeSet::new();
    for c in &cfg.connectors {
        let name = &c.instance_id;
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(cfg_err(format!(
                "instance_id `{name}` must be [A-Za-z0-9_-]+"
            )));
        }
        if !ids.insert(name.clone()) {
            return Err(cfg_err(format!("duplicate instance_id `{name}`")));
        }
        if !sources.insert(c.source_id.clone()) {
            return Err(cfg_err(format!(
                "source `{}` has two connectors",
                c.source_id
            )));
        }
        if !site_sources.contains(&c.source_id) {
            return Err(cfg_err(format!(
                "connector `{name}` serves source `{}`, which no asset in the site model uses",
                c.source_id
            )));
        }
        for f in [&c.binary, &c.manifest] {
            if f.is_empty() || f.contains('/') || f.contains("..") {
                return Err(cfg_err(format!(
                    "`{f}` must be a plain file name inside package_dir"
                )));
            }
        }
        if c.endpoints.is_empty() {
            return Err(cfg_err(format!(
                "connector `{name}` has no approved OT endpoint"
            )));
        }
        if c.allowed_protocol_families.is_empty() {
            return Err(cfg_err(format!(
                "connector `{name}` allows no protocol family"
            )));
        }
    }
    Ok(())
}

/// One live, supervised connector.
pub struct LiveConnector {
    source_id: SourceId,
    instance_id: String,
    manifest: ConnectorManifest,
    transport: TransportProfile,
    caps: CapabilityFlags,
    conn: Mutex<SupervisedConnector>,
    supervisor: Arc<Mutex<ConnectorSupervisor>>,
}

impl LiveConnector {
    pub fn instance_id(&self) -> &str {
        &self.instance_id
    }

    pub async fn state(&self) -> ConnectorState {
        self.conn.lock().await.state()
    }

    /// Detects a dead worker and restarts it (with back-off; quarantine after repeated crashes).
    async fn ensure_running(&self, conn: &mut SupervisedConnector) -> Result<(), AppError> {
        let _ = conn.poll_process_status();
        match conn.state() {
            ConnectorState::Running => Ok(()),
            ConnectorState::Quarantined => Err(AppError::ConnectorUnavailable(format!(
                "connector `{}` is quarantined after repeated crashes; an operator must clear it",
                self.instance_id
            ))),
            _ => {
                let mut sup = self.supervisor.lock().await;
                let s = &mut *sup;
                conn.handle_crash_and_maybe_recover(
                    &s.trust_store,
                    &mut s.downgrade_guard,
                    &s.capability_policy,
                )
                .await
                .map_err(|e| AppError::ConnectorUnavailable(e.to_string()))?;
                if conn.state() == ConnectorState::Running {
                    Ok(())
                } else {
                    Err(AppError::ConnectorUnavailable(format!(
                        "connector `{}` is {:?}",
                        self.instance_id,
                        conn.state()
                    )))
                }
            }
        }
    }

    /// Health check used by the background monitor.
    pub async fn health_tick(&self) {
        let mut conn = self.conn.lock().await;
        if conn.state() == ConnectorState::Running && conn.check_health().await.is_ok() {
            return;
        }
        if let Err(e) = self.ensure_running(&mut conn).await {
            eprintln!("ergon-mcp: connector `{}`: {e}", self.instance_id);
        }
    }

    /// Process id of the sandboxed worker, if running.
    pub async fn child_pid(&self) -> Option<u32> {
        self.conn.lock().await.child_pid()
    }

    pub async fn stop(&self) {
        let _ = self.conn.lock().await.stop().await;
    }
}

#[async_trait]
impl ConnectorPort for LiveConnector {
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
        let mut conn = self.conn.lock().await;
        self.ensure_running(&mut conn).await?;
        let adapter = SupervisedUdsConnectorAdapter::from_supervised(&conn, self.source_id.clone())
            .map_err(|e| AppError::ConnectorUnavailable(e.to_string()))?;
        let result = adapter.read_batch(tenant_id, tags).await;
        if result.is_err() {
            // Let the next call (or the health monitor) see a crash promptly.
            let _ = conn.poll_process_status();
        }
        result
    }

    async fn diagnose(&self) -> Result<(bool, String), AppError> {
        let conn = self.conn.lock().await;
        let adapter = SupervisedUdsConnectorAdapter::from_supervised(&conn, self.source_id.clone())
            .map_err(|e| AppError::ConnectorUnavailable(e.to_string()))?;
        adapter.diagnose().await
    }
}

/// Verifies and launches every configured connector. On any failure, connectors already
/// started are stopped and the error is returned (fail closed: no partial start).
pub async fn launch_all(
    cfg: &LiveConnectorsConfig,
    site_sources: &BTreeSet<SourceId>,
    tenant: TenantId,
    connector_audit: Arc<dyn AuditPort>,
) -> Result<Vec<Arc<LiveConnector>>, AppError> {
    validate(cfg, site_sources)?;
    let now = now_unix();

    let mut trust = SigningKeyTrustStore::new();
    for k in &cfg.trusted_keys {
        trust.add_key(TrustedSigningKey {
            key_id: k.key_id.clone(),
            verifying_key: parse_public_key(&k.public_key_hex)?,
            valid_from_unix: k.valid_from_unix,
            valid_until_unix: k.valid_until_unix,
            state: TrustedKeyState::Active,
        });
    }

    let mut specs = Vec::new();
    let mut policy = SupervisorCapabilityPolicy::new();
    for c in &cfg.connectors {
        let manifest_path = c.package_dir.join(&c.manifest);
        let text = std::fs::read_to_string(&manifest_path)
            .map_err(|e| cfg_err(format!("{}: {e}", manifest_path.display())))?;
        let manifest: SignedConnectorPackageManifest = serde_json::from_str(&text)
            .map_err(|e| cfg_err(format!("{}: {e}", manifest_path.display())))?;
        policy.allow_connector(
            &manifest.connector_id,
            AuthorizedConnectorPolicy {
                allowed_protocol_families: c.allowed_protocol_families.clone(),
                // ADR-016: read-only until the write path and its safety case exist.
                max_capabilities: CapabilityFlags::read_only_default(),
                max_memory_mb: c.limits.max_memory_mb,
                max_cpu_percent: c.limits.max_cpu_percent,
                max_pids: c.limits.max_pids,
                max_open_files: c.limits.max_open_files,
                max_grpc_message_bytes: c.limits.max_grpc_message_bytes,
                allow_udp_dns: false,
            },
        );
        let gateway_version = semver::Version::parse(env!("CARGO_PKG_VERSION"))
            .map_err(|e| cfg_err(e.to_string()))?;
        specs.push((
            c,
            ConnectorLaunchSpec {
                connector_binary_path: c.package_dir.join(&c.binary),
                manifest,
                approved_ot_endpoints: c.endpoints.clone(),
                extra_args: c.args.clone(),
                extra_ro_paths: c.ro_paths.clone(),
                extra_env_allowlist: c.env.clone(),
                isolation_mode: c.isolation_mode,
                verify_options: BinaryVerifyOptions {
                    trusted_root: Some(c.package_dir.clone()),
                    require_exec_bit: true,
                    gateway_version,
                    target_platform: std::env::consts::OS.into(),
                    target_arch: std::env::consts::ARCH.into(),
                    now_unix: now,
                },
                restart_policy: RestartPolicy::default(),
            },
        ));
    }

    let supervisor = ConnectorSupervisor::new(
        trust,
        policy,
        &cfg.runtime_dir,
        &cfg.sandbox_exec,
        connector_audit,
        tenant,
    )
    .map_err(|e| cfg_err(e.to_string()))?;
    let supervisor = Arc::new(Mutex::new(supervisor));

    let mut live: Vec<Arc<LiveConnector>> = Vec::new();
    for (c, spec) in specs {
        let launched = supervisor.lock().await.launch(&c.instance_id, spec).await;
        let conn = match launched {
            Ok(conn) => conn,
            Err(e) => {
                for l in &live {
                    l.stop().await;
                }
                return Err(AppError::ConnectorUnavailable(format!(
                    "connector `{}` failed to start: {e}",
                    c.instance_id
                )));
            }
        };
        let adapter = SupervisedUdsConnectorAdapter::from_supervised(&conn, c.source_id.clone())
            .map_err(|e| AppError::ConnectorUnavailable(e.to_string()))?;
        live.push(Arc::new(LiveConnector {
            source_id: c.source_id.clone(),
            instance_id: c.instance_id.clone(),
            manifest: adapter.manifest().clone(),
            transport: adapter.transport_profile().clone(),
            caps: *adapter.capabilities(),
            conn: Mutex::new(conn),
            supervisor: supervisor.clone(),
        }));
    }
    Ok(live)
}

/// Background health monitor; runs until the returned handle is aborted.
pub fn spawn_health_monitor(
    connectors: Vec<Arc<LiveConnector>>,
    interval_secs: u64,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(interval_secs.max(1)));
        tick.tick().await;
        loop {
            tick.tick().await;
            for c in &connectors {
                c.health_tick().await;
            }
        }
    })
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(json: serde_json::Value) -> LiveConnectorsConfig {
        serde_json::from_value(json).unwrap()
    }

    fn base() -> serde_json::Value {
        serde_json::json!({
            "runtime_dir": "/tmp/ergon-rt",
            "sandbox_exec": "/usr/lib/ergon/sensifai-sandbox-exec",
            "trusted_keys": [{"key_id": "k", "public_key_hex": "00", "valid_from_unix": 0, "valid_until_unix": 1}],
            "connectors": [{
                "instance_id": "plc-line1", "source_id": "plc-line1",
                "package_dir": "/opt/ergon/connectors", "binary": "modbus.bin", "manifest": "modbus.manifest.json",
                "allowed_protocol_families": ["modbus"],
                "endpoints": [{"endpoint_id": "plc", "target_addr": "10.0.0.5:502", "local_sandbox_port": 502,
                               "protocol_name": "modbus", "guard": "ModbusTcpReadOnly"}],
                "isolation_mode": "ProductionMandatory"
            }]
        })
    }

    fn sources(s: &[&str]) -> BTreeSet<SourceId> {
        s.iter().map(|x| SourceId::new(x).unwrap()).collect()
    }

    #[test]
    fn valid_config_passes_and_defaults_apply() {
        let c = cfg(base());
        assert_eq!(c.health_interval_secs, 10);
        assert_eq!(c.connectors[0].limits.max_memory_mb, 256);
        validate(&c, &sources(&["plc-line1"])).unwrap();
    }

    #[test]
    fn shipped_example_config_parses_and_validates() {
        let c: LiveConnectorsConfig =
            serde_json::from_str(include_str!("../demo/connectors.example.json")).unwrap();
        validate(&c, &sources(&["plc-line1"])).unwrap();
    }

    #[test]
    fn connector_for_an_unknown_source_is_rejected() {
        assert!(validate(&cfg(base()), &sources(&["other"])).is_err());
    }

    #[test]
    fn path_tricks_and_missing_endpoints_are_rejected() {
        let mut v = base();
        v["connectors"][0]["binary"] = "../../bin/sh".into();
        assert!(validate(&cfg(v), &sources(&["plc-line1"])).is_err());
        let mut v = base();
        v["connectors"][0]["endpoints"] = serde_json::json!([]);
        assert!(validate(&cfg(v), &sources(&["plc-line1"])).is_err());
        let mut v = base();
        v["connectors"][0]["instance_id"] = "a/b".into();
        assert!(validate(&cfg(v), &sources(&["plc-line1"])).is_err());
    }

    #[test]
    fn endpoints_must_name_their_guard() {
        let mut v = base();
        v["connectors"][0]["endpoints"][0]
            .as_object_mut()
            .unwrap()
            .remove("guard");
        assert!(serde_json::from_value::<LiveConnectorsConfig>(v).is_err());
    }

    #[test]
    fn signing_keys_must_be_owner_only_and_signatures_verify() {
        let dir = std::env::temp_dir().join(format!("ergon-key-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let key = dir.join("key.hex");
        std::fs::write(&key, hex::encode([7u8; 32])).unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load_signing_key(&key).is_err());
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
        let sk = load_signing_key(&key).unwrap();
        let pk = parse_public_key(&hex::encode(sk.verifying_key().to_bytes())).unwrap();
        assert_eq!(pk, sk.verifying_key());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
