//! Versioned signed connector package manifest (`sensifai.manifest.v2`),
//! canonical deterministic serialization, Ed25519 trust store with key rotation
//! & revocation, downgrade protection, and independent supervisor capability policy.

use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use semver::{Version, VersionReq};
use sensifai_domain::CapabilityFlags;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{CONTRACT_VERSION_V1, ConnectorContractError, ConnectorManifest};

pub const MANIFEST_SCHEMA_V2: &str = "sensifai.manifest.v2";
pub const SIGNING_ALGO_ED25519: &str = "ed25519";
const CANONICAL_DOMAIN_PREFIX: &[u8] = b"sensifai.connector.manifest.v2\0";
const MAX_CLOCK_SKEW_SECS: i64 = 300;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestResourceLimits {
    pub max_memory_mb: u64,
    pub max_cpu_percent: u32,
    pub max_pids: u32,
    pub max_open_files: u64,
    pub startup_timeout_ms: u64,
    pub shutdown_timeout_ms: u64,
    pub request_timeout_ms: u64,
    pub max_grpc_message_bytes: usize,
}

impl Default for ManifestResourceLimits {
    fn default() -> Self {
        Self {
            max_memory_mb: 128,
            max_cpu_percent: 50,
            max_pids: 32,
            max_open_files: 64,
            startup_timeout_ms: 5_000,
            shutdown_timeout_ms: 2_000,
            request_timeout_ms: 2_000,
            max_grpc_message_bytes: 1_048_576,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeRequirements {
    pub requires_netns: bool,
    pub requires_landlock: bool,
    pub requires_seccomp: bool,
    pub allow_udp_dns: bool,
    pub required_read_paths: Vec<String>,
}

impl Default for RuntimeRequirements {
    fn default() -> Self {
        Self {
            requires_netns: true,
            requires_landlock: true,
            requires_seccomp: true,
            allow_udp_dns: false,
            required_read_paths: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageMetadata {
    pub protocol_family: String,
    pub spdx_license: String,
    pub publisher: String,
    pub build_timestamp_unix: i64,
}

/// Complete Stage 03 versioned signed connector manifest (`sensifai.manifest.v2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedConnectorPackageManifest {
    pub manifest_schema_version: String,
    pub connector_id: String,
    pub connector_version: String,
    pub platform: String,
    pub arch: String,
    pub binary_sha256: String,
    pub contract_version: String,
    pub gateway_compat_range: String,
    pub key_id: String,
    pub signing_algorithm: String,
    pub created_at_unix: i64,
    pub expires_at_unix: i64,
    pub capabilities: CapabilityFlags,
    pub resource_limits: ManifestResourceLimits,
    pub runtime_requirements: RuntimeRequirements,
    pub package_metadata: PackageMetadata,
    pub ed25519_signature_hex: String,
}

#[derive(Serialize)]
struct CanonicalManifestPayload<'a> {
    manifest_schema_version: &'a str,
    connector_id: &'a str,
    connector_version: &'a str,
    platform: &'a str,
    arch: &'a str,
    binary_sha256: &'a str,
    contract_version: &'a str,
    gateway_compat_range: &'a str,
    key_id: &'a str,
    signing_algorithm: &'a str,
    created_at_unix: i64,
    expires_at_unix: i64,
    capabilities: &'a CapabilityFlags,
    resource_limits: &'a ManifestResourceLimits,
    runtime_requirements: &'a RuntimeRequirements,
    package_metadata: &'a PackageMetadata,
}

impl SignedConnectorPackageManifest {
    /// Deterministic domain-separated byte sequence covered by the Ed25519 signature.
    pub fn canonical_signing_bytes(&self) -> Result<Vec<u8>, ConnectorContractError> {
        let normalized_digest = self.binary_sha256.to_ascii_lowercase();
        let payload = CanonicalManifestPayload {
            manifest_schema_version: &self.manifest_schema_version,
            connector_id: &self.connector_id,
            connector_version: &self.connector_version,
            platform: &self.platform,
            arch: &self.arch,
            binary_sha256: &normalized_digest,
            contract_version: &self.contract_version,
            gateway_compat_range: &self.gateway_compat_range,
            key_id: &self.key_id,
            signing_algorithm: &self.signing_algorithm,
            created_at_unix: self.created_at_unix,
            expires_at_unix: self.expires_at_unix,
            capabilities: &self.capabilities,
            resource_limits: &self.resource_limits,
            runtime_requirements: &self.runtime_requirements,
            package_metadata: &self.package_metadata,
        };
        let encoded = serde_json::to_vec(&payload)
            .map_err(|e| ConnectorContractError::ManifestValidationFailed(e.to_string()))?;
        let mut out = Vec::with_capacity(CANONICAL_DOMAIN_PREFIX.len() + encoded.len());
        out.extend_from_slice(CANONICAL_DOMAIN_PREFIX);
        out.extend_from_slice(&encoded);
        Ok(out)
    }

    /// Signs this manifest cleanly with an Ed25519 signing key.
    pub fn sign(&mut self, signing_key: &SigningKey) -> Result<(), ConnectorContractError> {
        self.signing_algorithm = SIGNING_ALGO_ED25519.to_string();
        self.binary_sha256 = self.binary_sha256.to_ascii_lowercase();
        let bytes = self.canonical_signing_bytes()?;
        let sig = signing_key.sign(&bytes);
        self.ed25519_signature_hex = hex::encode(sig.to_bytes());
        Ok(())
    }

    /// Projects the signed v2 manifest into Stage 02's summary `ConnectorManifest`
    /// used during live gRPC handshake checks.
    pub fn to_handshake_summary(&self) -> ConnectorManifest {
        ConnectorManifest {
            connector_id: self.connector_id.clone(),
            connector_version: self.connector_version.clone(),
            contract_version: self.contract_version.clone(),
            protocol_family: self.package_metadata.protocol_family.clone(),
            spdx_license: self.package_metadata.spdx_license.clone(),
            binary_sha256: self.binary_sha256.clone(),
            ed25519_signature_hex: self.ed25519_signature_hex.clone(),
            capabilities: self.capabilities,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TrustedKeyState {
    Active,
    GraceRotated {
        retired_at_unix: i64,
    },
    Revoked {
        revoked_at_unix: i64,
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedSigningKey {
    pub key_id: String,
    pub verifying_key: VerifyingKey,
    pub valid_from_unix: i64,
    pub valid_until_unix: i64,
    pub state: TrustedKeyState,
}

/// Trust store supporting key rotation and explicit revocation checks.
#[derive(Debug, Default, Clone)]
pub struct SigningKeyTrustStore {
    keys: BTreeMap<String, TrustedSigningKey>,
    revoked_key_ids: BTreeSet<String>,
}

impl SigningKeyTrustStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_key(&mut self, key: TrustedSigningKey) {
        if matches!(key.state, TrustedKeyState::Revoked { .. }) {
            self.revoked_key_ids.insert(key.key_id.clone());
        }
        self.keys.insert(key.key_id.clone(), key);
    }

    /// Rotates out `old_key_id` into grace period and adds `new_key` as `Active`.
    pub fn rotate_key(
        &mut self,
        old_key_id: &str,
        grace_until_unix: i64,
        new_key: TrustedSigningKey,
    ) -> Result<(), ConnectorContractError> {
        let old = self.keys.get_mut(old_key_id).ok_or_else(|| {
            ConnectorContractError::UnknownSigningKey(format!(
                "cannot rotate unknown key `{old_key_id}`"
            ))
        })?;
        old.state = TrustedKeyState::GraceRotated {
            retired_at_unix: grace_until_unix,
        };
        old.valid_until_unix = old.valid_until_unix.min(grace_until_unix);
        self.add_key(new_key);
        Ok(())
    }

    pub fn revoke_key(&mut self, key_id: &str, revoked_at_unix: i64, reason: impl Into<String>) {
        let reason_str = reason.into();
        self.revoked_key_ids.insert(key_id.to_string());
        if let Some(k) = self.keys.get_mut(key_id) {
            k.state = TrustedKeyState::Revoked {
                revoked_at_unix,
                reason: reason_str,
            };
        }
    }

    pub fn resolve_for_verification(
        &self,
        key_id: &str,
        now_unix: i64,
    ) -> Result<&TrustedSigningKey, ConnectorContractError> {
        if self.revoked_key_ids.contains(key_id) {
            return Err(ConnectorContractError::RevokedSigningKey(
                key_id.to_string(),
            ));
        }
        let rec = self
            .keys
            .get(key_id)
            .ok_or_else(|| ConnectorContractError::UnknownSigningKey(key_id.to_string()))?;
        match &rec.state {
            TrustedKeyState::Revoked { reason, .. } => {
                return Err(ConnectorContractError::RevokedSigningKey(format!(
                    "{key_id}: {reason}"
                )));
            }
            TrustedKeyState::GraceRotated { retired_at_unix } if now_unix > *retired_at_unix => {
                return Err(ConnectorContractError::ExpiredSigningKey(format!(
                    "rotated key `{key_id}` grace window ended at {retired_at_unix}"
                )));
            }
            _ => {}
        }
        if now_unix < rec.valid_from_unix || now_unix > rec.valid_until_unix {
            return Err(ConnectorContractError::ExpiredSigningKey(format!(
                "key `{key_id}` outside validity [{}, {}] at {now_unix}",
                rec.valid_from_unix, rec.valid_until_unix
            )));
        }
        Ok(rec)
    }
}

/// Persistent or in-memory monotonic SemVer floor protecting against downgrade attacks.
#[derive(Debug, Default, Clone)]
pub struct VersionDowngradeGuard {
    floors: BTreeMap<String, Version>,
}

impl VersionDowngradeGuard {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_floor(&mut self, connector_id: impl Into<String>, min_version: Version) {
        self.floors.insert(connector_id.into(), min_version);
    }

    pub fn check_and_record(
        &mut self,
        connector_id: &str,
        candidate: &Version,
    ) -> Result<(), ConnectorContractError> {
        if let Some(floor) = self.floors.get(connector_id)
            && candidate < floor
        {
            return Err(ConnectorContractError::DowngradeRejected {
                connector_id: connector_id.to_string(),
                candidate: candidate.to_string(),
                minimum_allowed: floor.to_string(),
            });
        }
        self.floors
            .insert(connector_id.to_string(), candidate.clone());
        Ok(())
    }
}

/// Independent supervisor policy per connector: manifests can NEVER escalate permissions
/// or resource budgets beyond supervisor authorization.
#[derive(Debug, Clone)]
pub struct AuthorizedConnectorPolicy {
    pub allowed_protocol_families: BTreeSet<String>,
    pub max_capabilities: CapabilityFlags,
    pub max_memory_mb: u64,
    pub max_cpu_percent: u32,
    pub max_pids: u32,
    pub max_open_files: u64,
    pub max_grpc_message_bytes: usize,
    pub allow_udp_dns: bool,
}

#[derive(Debug, Default, Clone)]
pub struct SupervisorCapabilityPolicy {
    connectors: BTreeMap<String, AuthorizedConnectorPolicy>,
}

impl SupervisorCapabilityPolicy {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn allow_connector(
        &mut self,
        connector_id: impl Into<String>,
        policy: AuthorizedConnectorPolicy,
    ) {
        self.connectors.insert(connector_id.into(), policy);
    }

    pub fn check_manifest(
        &self,
        manifest: &SignedConnectorPackageManifest,
    ) -> Result<&AuthorizedConnectorPolicy, ConnectorContractError> {
        manifest.capabilities.ensure_v1_read_only()?;
        let policy = self.connectors.get(&manifest.connector_id).ok_or_else(|| {
            ConnectorContractError::UnauthorizedCapability(format!(
                "connector `{}` is not registered in supervisor capability allowlist",
                manifest.connector_id
            ))
        })?;
        if !policy
            .allowed_protocol_families
            .contains(&manifest.package_metadata.protocol_family)
        {
            return Err(ConnectorContractError::UnauthorizedCapability(format!(
                "protocol family `{}` not authorized for `{}`",
                manifest.package_metadata.protocol_family, manifest.connector_id
            )));
        }

        let req = &manifest.capabilities;
        let max = &policy.max_capabilities;
        let disallowed = [
            (
                req.supports_browse && !max.supports_browse,
                "supports_browse",
            ),
            (
                req.supports_subscribe && !max.supports_subscribe,
                "supports_subscribe",
            ),
            (
                req.supports_history && !max.supports_history,
                "supports_history",
            ),
            (
                req.supports_aggregates && !max.supports_aggregates,
                "supports_aggregates",
            ),
            (
                req.supports_alarms && !max.supports_alarms,
                "supports_alarms",
            ),
            (req.supports_tls && !max.supports_tls, "supports_tls"),
            (
                req.supports_metadata_units && !max.supports_metadata_units,
                "supports_metadata_units",
            ),
        ];
        for (violated, name) in disallowed {
            if violated {
                return Err(ConnectorContractError::UnauthorizedCapability(format!(
                    "connector `{}` declared `{name}` which is denied by supervisor policy",
                    manifest.connector_id
                )));
            }
        }

        if manifest.runtime_requirements.allow_udp_dns && !policy.allow_udp_dns {
            return Err(ConnectorContractError::UnauthorizedCapability(format!(
                "connector `{}` requested UDP/DNS access which is denied by supervisor policy",
                manifest.connector_id
            )));
        }
        let r = &manifest.resource_limits;
        if r.max_memory_mb == 0
            || r.max_memory_mb > policy.max_memory_mb
            || r.max_cpu_percent == 0
            || r.max_cpu_percent > policy.max_cpu_percent
            || r.max_pids == 0
            || r.max_pids > policy.max_pids
            || r.max_open_files < 16
            || r.max_open_files > policy.max_open_files
            || r.max_grpc_message_bytes == 0
            || r.max_grpc_message_bytes > policy.max_grpc_message_bytes
        {
            return Err(ConnectorContractError::UnauthorizedCapability(format!(
                "connector `{}` resource request exceeds supervisor ceilings",
                manifest.connector_id
            )));
        }
        Ok(policy)
    }
}

#[derive(Debug, Clone)]
pub struct VerificationContext<'a> {
    pub gateway_version: &'a Version,
    pub target_platform: &'a str,
    pub target_arch: &'a str,
    pub now_unix: i64,
}

#[derive(Debug, Clone)]
pub struct VerifiedManifestReceipt {
    pub connector_id: String,
    pub version: Version,
    pub binary_sha256: String,
    pub key_id: String,
    pub capabilities: CapabilityFlags,
    pub effective_limits: ManifestResourceLimits,
}

/// Full fail-closed Stage 03 §3 verification of manifest schema, expiry, platform/arch,
/// Gateway SemVer compatibility, structural v1.x read-only lock, Ed25519 trust store
/// signature, SHA-256 digest of exact open-descriptor bytes, downgrade protection, and
/// supervisor capability policy.
pub fn verify_signed_package_manifest(
    manifest: &SignedConnectorPackageManifest,
    binary_bytes: &[u8],
    trust_store: &SigningKeyTrustStore,
    downgrade_guard: &mut VersionDowngradeGuard,
    policy: &SupervisorCapabilityPolicy,
    ctx: &VerificationContext<'_>,
) -> Result<VerifiedManifestReceipt, ConnectorContractError> {
    if manifest.manifest_schema_version != MANIFEST_SCHEMA_V2 {
        return Err(ConnectorContractError::ManifestValidationFailed(format!(
            "unsupported manifest schema `{}` (expected `{MANIFEST_SCHEMA_V2}`)",
            manifest.manifest_schema_version
        )));
    }
    if manifest.contract_version != CONTRACT_VERSION_V1 {
        return Err(ConnectorContractError::ContractVersionMismatch {
            expected: CONTRACT_VERSION_V1.to_string(),
            actual: manifest.contract_version.clone(),
        });
    }
    if manifest.connector_id.trim().is_empty()
        || manifest.connector_id.contains("..")
        || manifest.connector_id.contains('/')
    {
        return Err(ConnectorContractError::ManifestValidationFailed(
            "invalid connector_id".into(),
        ));
    }
    if manifest.platform != ctx.target_platform || manifest.arch != ctx.target_arch {
        return Err(ConnectorContractError::ManifestValidationFailed(format!(
            "platform/arch mismatch: manifest `{}/{}` vs host `{}/{}`",
            manifest.platform, manifest.arch, ctx.target_platform, ctx.target_arch
        )));
    }
    if manifest.signing_algorithm != SIGNING_ALGO_ED25519 {
        return Err(ConnectorContractError::InvalidManifestSignature(format!(
            "unsupported signing_algorithm `{}`",
            manifest.signing_algorithm
        )));
    }
    if manifest.expires_at_unix <= manifest.created_at_unix {
        return Err(ConnectorContractError::ExpiredManifest(
            "manifest expires_at_unix <= created_at_unix".into(),
        ));
    }
    if ctx.now_unix > manifest.expires_at_unix {
        return Err(ConnectorContractError::ExpiredManifest(format!(
            "manifest expired at {} (now={})",
            manifest.expires_at_unix, ctx.now_unix
        )));
    }
    if manifest.created_at_unix > ctx.now_unix + MAX_CLOCK_SKEW_SECS {
        return Err(ConnectorContractError::ExpiredManifest(format!(
            "manifest created_at_unix {} too far in future (now={})",
            manifest.created_at_unix, ctx.now_unix
        )));
    }

    let version = Version::parse(&manifest.connector_version).map_err(|e| {
        ConnectorContractError::ManifestValidationFailed(format!(
            "invalid connector_version SemVer `{}`: {e}",
            manifest.connector_version
        ))
    })?;
    let compat_req = VersionReq::parse(&manifest.gateway_compat_range).map_err(|e| {
        ConnectorContractError::ManifestValidationFailed(format!(
            "invalid gateway_compat_range `{}`: {e}",
            manifest.gateway_compat_range
        ))
    })?;
    if !compat_req.matches(ctx.gateway_version) {
        return Err(ConnectorContractError::ManifestValidationFailed(format!(
            "gateway version `{}` outside compat range `{}`",
            ctx.gateway_version, manifest.gateway_compat_range
        )));
    }

    // 1. Structural v1.x read-only lock & independent supervisor capability check
    manifest.capabilities.ensure_v1_read_only()?;
    let _auth_policy = policy.check_manifest(manifest)?;

    // 2. Trust store key resolution (unknown / revoked / expired / rotated)
    let key = trust_store.resolve_for_verification(&manifest.key_id, ctx.now_unix)?;

    // 3. Strict Ed25519 signature over canonical deterministic serialization
    let sig_bytes = hex::decode(&manifest.ed25519_signature_hex)
        .map_err(|e| ConnectorContractError::InvalidManifestSignature(e.to_string()))?;
    let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| {
        ConnectorContractError::InvalidManifestSignature(
            "expected 64-byte Ed25519 signature".into(),
        )
    })?;
    let sig = Signature::from_bytes(&sig_arr);
    let canonical = manifest.canonical_signing_bytes()?;
    key.verifying_key
        .verify_strict(&canonical, &sig)
        .map_err(|e| ConnectorContractError::InvalidManifestSignature(e.to_string()))?;

    // 4. Exact SHA-256 digest verification over opened descriptor bytes
    if manifest.binary_sha256.len() != 64 {
        return Err(ConnectorContractError::ManifestValidationFailed(
            "binary_sha256 must be 64 hex chars".into(),
        ));
    }
    let mut hasher = Sha256::new();
    hasher.update(binary_bytes);
    let actual_digest = hex::encode(hasher.finalize());
    if !actual_digest.eq_ignore_ascii_case(&manifest.binary_sha256) {
        return Err(ConnectorContractError::BinaryDigestMismatch {
            expected: manifest.binary_sha256.clone(),
            actual: actual_digest,
        });
    }

    // 5. Monotonic version downgrade protection (recorded only after signature+digest succeed)
    downgrade_guard.check_and_record(&manifest.connector_id, &version)?;

    Ok(VerifiedManifestReceipt {
        connector_id: manifest.connector_id.clone(),
        version,
        binary_sha256: actual_digest,
        key_id: manifest.key_id.clone(),
        capabilities: manifest.capabilities,
        effective_limits: manifest.resource_limits.clone(),
    })
}

/// Validates a live gRPC `HandshakeResponse` against both the signed manifest v2
/// and independent `AuthorizedConnectorPolicy`, rejecting structural writes or
/// runtime capability escalation.
pub fn verify_live_handshake_against_policy(
    resp: &crate::pb::HandshakeResponse,
    manifest: &SignedConnectorPackageManifest,
    policy: &AuthorizedConnectorPolicy,
) -> Result<CapabilityFlags, ConnectorContractError> {
    let domain_caps = crate::verify_handshake_response(resp, &manifest.to_handshake_summary())?;
    if resp.connector_id != manifest.connector_id
        || resp.connector_version != manifest.connector_version
        || resp.protocol_family != manifest.package_metadata.protocol_family
    {
        return Err(ConnectorContractError::ManifestValidationFailed(format!(
            "handshake identity `{}`/`{}`/`{}` does not match manifest `{}`/`{}`/`{}`",
            resp.connector_id,
            resp.connector_version,
            resp.protocol_family,
            manifest.connector_id,
            manifest.connector_version,
            manifest.package_metadata.protocol_family
        )));
    }
    let m = &manifest.capabilities;
    let p = &policy.max_capabilities;
    let checks = [
        (
            domain_caps.supports_browse,
            m.supports_browse && p.supports_browse,
            "supports_browse",
        ),
        (
            domain_caps.supports_subscribe,
            m.supports_subscribe && p.supports_subscribe,
            "supports_subscribe",
        ),
        (
            domain_caps.supports_history,
            m.supports_history && p.supports_history,
            "supports_history",
        ),
        (
            domain_caps.supports_aggregates,
            m.supports_aggregates && p.supports_aggregates,
            "supports_aggregates",
        ),
        (
            domain_caps.supports_alarms,
            m.supports_alarms && p.supports_alarms,
            "supports_alarms",
        ),
        (
            domain_caps.supports_tls,
            m.supports_tls && p.supports_tls,
            "supports_tls",
        ),
        (
            domain_caps.supports_metadata_units,
            m.supports_metadata_units && p.supports_metadata_units,
            "supports_metadata_units",
        ),
    ];
    for (claimed, allowed, name) in checks {
        if claimed && !allowed {
            return Err(ConnectorContractError::UnauthorizedCapability(format!(
                "live handshake claimed `{name}` outside manifest/policy authorization"
            )));
        }
    }
    Ok(domain_caps)
}
