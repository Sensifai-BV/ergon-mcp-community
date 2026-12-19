#![forbid(unsafe_code)]
//! Versioned gRPC/Protobuf v1 connector contract, manifest signature verification,
//! remote mTLS vs. local UDS transport profiles, and v1.x read-only safety validation.

pub mod configs;
pub mod manifest;

pub mod pb {
    tonic::include_proto!("sensifai.connector.v1");
}

pub use configs::{
    AllowlistedSqlQuery, HttpReadMethod, I3xPreviewConfig, I3xReadOperation, ModbusEndpointMode,
    ModbusTcpConfig, MqttConsumerConfig, MqttProtocolVersion, RestReadOnlyConfig,
    SqlAllowlistConfig, SqlEngineKind,
};

pub use manifest::{
    AuthorizedConnectorPolicy, MANIFEST_SCHEMA_V2, ManifestResourceLimits, PackageMetadata,
    RuntimeRequirements, SIGNING_ALGO_ED25519, SignedConnectorPackageManifest,
    SigningKeyTrustStore, SupervisorCapabilityPolicy, TrustedKeyState, TrustedSigningKey,
    VerificationContext, VerifiedManifestReceipt, VersionDowngradeGuard,
    verify_live_handshake_against_policy, verify_signed_package_manifest,
};

use ed25519_dalek::{Signature, VerifyingKey};
use sensifai_domain::{
    CapabilityFlags, ClockOrigin as DomainClockOrigin, DataQuality as DomainDataQuality,
    DomainError, TelemetrySample, TypedValue,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

pub const CONTRACT_VERSION_V1: &str = "sensifai.connector.v1";

#[derive(Debug, Error)]
pub enum ConnectorContractError {
    #[error("structural write capability forbidden in v1.x: {0}")]
    WriteCapabilityForbidden(String),

    #[error("connector manifest SHA-256 mismatch: expected `{expected}`, got `{actual}`")]
    BinaryDigestMismatch { expected: String, actual: String },

    #[error("connector manifest Ed25519 signature invalid: {0}")]
    InvalidManifestSignature(String),

    #[error("unknown signing key `{0}`")]
    UnknownSigningKey(String),

    #[error("revoked signing key `{0}`")]
    RevokedSigningKey(String),

    #[error("expired signing key `{0}`")]
    ExpiredSigningKey(String),

    #[error("expired or future-dated manifest: {0}")]
    ExpiredManifest(String),

    #[error("version downgrade rejected for `{connector_id}`: `{candidate}` < `{minimum_allowed}`")]
    DowngradeRejected {
        connector_id: String,
        candidate: String,
        minimum_allowed: String,
    },

    #[error("unauthorized capability or resource claim: {0}")]
    UnauthorizedCapability(String),

    #[error("manifest validation failed: {0}")]
    ManifestValidationFailed(String),

    #[error("connector contract version mismatch: expected `{expected}`, got `{actual}`")]
    ContractVersionMismatch { expected: String, actual: String },

    #[error("connector handshake missing CapabilityFlags")]
    MissingCapabilities,

    #[error("insecure or invalid connector transport configuration: {0}")]
    InvalidTransportProfile(String),

    #[error("unsafe OPC UA connector configuration: {0}")]
    UnsafeOpcUaConfig(String),

    #[error("unsafe connector configuration: {0}")]
    UnsafeConnectorConfig(String),
}

impl From<DomainError> for ConnectorContractError {
    fn from(value: DomainError) -> Self {
        match value {
            DomainError::WriteCapabilityForbidden { detail } => {
                Self::WriteCapabilityForbidden(detail)
            }
            other => Self::InvalidTransportProfile(other.to_string()),
        }
    }
}

/// Signed connector manifest verified before spawning or connecting to a worker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectorManifest {
    pub connector_id: String,
    pub connector_version: String,
    pub contract_version: String,
    pub protocol_family: String,
    pub spdx_license: String,
    pub binary_sha256: String,
    pub ed25519_signature_hex: String,
    pub capabilities: CapabilityFlags,
}

impl ConnectorManifest {
    /// Canonical signed payload string covered by the Ed25519 signature.
    pub fn signing_payload(&self) -> Vec<u8> {
        format!(
            "{}:{}:{}:{}:{}:{}:ro={}",
            self.contract_version,
            self.connector_id,
            self.connector_version,
            self.protocol_family,
            self.spdx_license,
            self.binary_sha256,
            !self.capabilities.supports_controlled_write
        )
        .into_bytes()
    }
}

/// Verifies manifest structural read-only lock, contract version, SHA-256 binary digest,
/// and strict Ed25519 signature before a connector binary may be launched.
pub fn verify_manifest_and_binary(
    manifest: &ConnectorManifest,
    binary_bytes: &[u8],
    trusted_key: &VerifyingKey,
) -> Result<(), ConnectorContractError> {
    if manifest.contract_version != CONTRACT_VERSION_V1 {
        return Err(ConnectorContractError::ContractVersionMismatch {
            expected: CONTRACT_VERSION_V1.to_string(),
            actual: manifest.contract_version.clone(),
        });
    }
    manifest.capabilities.ensure_v1_read_only()?;

    let sig_bytes = hex::decode(&manifest.ed25519_signature_hex)
        .map_err(|e| ConnectorContractError::InvalidManifestSignature(e.to_string()))?;
    let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| {
        ConnectorContractError::InvalidManifestSignature("expected 64-byte signature".into())
    })?;
    let sig = Signature::from_bytes(&sig_arr);
    trusted_key
        .verify_strict(&manifest.signing_payload(), &sig)
        .map_err(|e| ConnectorContractError::InvalidManifestSignature(e.to_string()))?;

    let mut hasher = Sha256::new();
    hasher.update(binary_bytes);
    let actual = hex::encode(hasher.finalize());
    if !actual.eq_ignore_ascii_case(&manifest.binary_sha256) {
        return Err(ConnectorContractError::BinaryDigestMismatch {
            expected: manifest.binary_sha256.clone(),
            actual,
        });
    }
    Ok(())
}

/// Verifies live gRPC `HandshakeResponse` against v1.x structural read-only rules and manifest.
pub fn verify_handshake_response(
    resp: &pb::HandshakeResponse,
    expected_manifest: &ConnectorManifest,
) -> Result<CapabilityFlags, ConnectorContractError> {
    if resp.contract_version != CONTRACT_VERSION_V1 {
        return Err(ConnectorContractError::ContractVersionMismatch {
            expected: CONTRACT_VERSION_V1.to_string(),
            actual: resp.contract_version.clone(),
        });
    }
    let pb_caps = resp
        .capabilities
        .as_ref()
        .ok_or(ConnectorContractError::MissingCapabilities)?;
    let domain_caps = CapabilityFlags {
        supports_browse: pb_caps.supports_browse,
        supports_subscribe: pb_caps.supports_subscribe,
        supports_history: pb_caps.supports_history,
        supports_aggregates: pb_caps.supports_aggregates,
        supports_alarms: pb_caps.supports_alarms,
        supports_tls: pb_caps.supports_tls,
        supports_metadata_units: pb_caps.supports_metadata_units,
        supports_controlled_write: pb_caps.supports_controlled_write,
    };
    domain_caps.ensure_v1_read_only()?;

    if !resp
        .manifest_sha256
        .eq_ignore_ascii_case(&expected_manifest.binary_sha256)
    {
        return Err(ConnectorContractError::BinaryDigestMismatch {
            expected: expected_manifest.binary_sha256.clone(),
            actual: resp.manifest_sha256.clone(),
        });
    }
    Ok(domain_caps)
}

/// Explicit connector transport security boundary (§2).
///
/// UDS is strictly permitted only for same-host PIDs; remote or multi-host connectors MUST
/// use `RemoteMtls` with explicit mutual TLS certs, CA pinning, SAN allowlist, network ACL,
/// and explicit authorization checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransportProfile {
    LocalUds {
        socket_path: String,
        require_same_uid: bool,
    },
    RemoteMtls {
        endpoint_url: String,
        server_ca_pem: String,
        client_cert_pem: String,
        client_key_pem: String,
        allowed_san_identities: Vec<String>,
        network_cidr_allowlist: Vec<String>,
        require_explicit_authz: bool,
    },
}

impl TransportProfile {
    pub fn validate(&self) -> Result<(), ConnectorContractError> {
        match self {
            Self::LocalUds {
                socket_path,
                require_same_uid,
            } => {
                if !socket_path.starts_with('/') || socket_path.contains("..") {
                    return Err(ConnectorContractError::InvalidTransportProfile(
                        "LocalUds requires clean absolute socket path without traversal".into(),
                    ));
                }
                if !*require_same_uid {
                    return Err(ConnectorContractError::InvalidTransportProfile(
                        "LocalUds must enforce same-UID / SO_PEERCRED verification".into(),
                    ));
                }
                Ok(())
            }
            Self::RemoteMtls {
                endpoint_url,
                server_ca_pem,
                client_cert_pem,
                client_key_pem,
                allowed_san_identities,
                network_cidr_allowlist,
                require_explicit_authz,
            } => {
                if !endpoint_url.starts_with("https://") {
                    return Err(ConnectorContractError::InvalidTransportProfile(
                        "RemoteMtls requires https:// (mTLS) endpoint URL".into(),
                    ));
                }
                if server_ca_pem.trim().is_empty()
                    || client_cert_pem.trim().is_empty()
                    || client_key_pem.trim().is_empty()
                {
                    return Err(ConnectorContractError::InvalidTransportProfile(
                        "RemoteMtls requires non-empty server CA, client cert, and client key PEMs"
                            .into(),
                    ));
                }
                if allowed_san_identities.is_empty() {
                    return Err(ConnectorContractError::InvalidTransportProfile(
                        "RemoteMtls requires explicit allowed_san_identities peer pinning".into(),
                    ));
                }
                if network_cidr_allowlist.is_empty()
                    || network_cidr_allowlist
                        .iter()
                        .any(|c| c == "0.0.0.0/0" || c == "::/0" || c == "*")
                {
                    return Err(ConnectorContractError::InvalidTransportProfile(
                        "RemoteMtls requires bounded non-wildcard network_cidr_allowlist".into(),
                    ));
                }
                if !*require_explicit_authz {
                    return Err(ConnectorContractError::InvalidTransportProfile(
                        "RemoteMtls requires explicit peer authorization enabled".into(),
                    ));
                }
                Ok(())
            }
        }
    }
}

/// Regression-enforced OPC UA connector configuration bounds derived from Stage 01 (§9).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpcUaConnectorConfig {
    pub trust_server_certs_auto: bool,
    pub verify_server_certs: bool,
    pub max_array_length: usize,
    pub max_notifications_per_publish: u32,
}

impl Default for OpcUaConnectorConfig {
    fn default() -> Self {
        Self {
            trust_server_certs_auto: false,
            verify_server_certs: true,
            max_array_length: 25_000,
            max_notifications_per_publish: 1_000,
        }
    }
}

impl OpcUaConnectorConfig {
    /// Ensures Stage 01 invariants: fail-closed PKI (`trust_server_certs_auto=false`), full X.509
    /// verification enabled, and `max_array_length >= max_notifications_per_publish` so
    /// multi-thousand-tag `PublishResponse`s are never dropped silently.
    pub fn validate(&self) -> Result<(), ConnectorContractError> {
        if self.trust_server_certs_auto || !self.verify_server_certs {
            return Err(ConnectorContractError::UnsafeOpcUaConfig(
                "auto-trusting OPC UA certificates or disabling X.509 verification is forbidden"
                    .into(),
            ));
        }
        if self.max_notifications_per_publish == 0
            || (self.max_array_length as u32) < self.max_notifications_per_publish
        {
            return Err(ConnectorContractError::UnsafeOpcUaConfig(format!(
                "max_array_length ({}) must be >= max_notifications_per_publish ({}) > 0",
                self.max_array_length, self.max_notifications_per_publish
            )));
        }
        Ok(())
    }
}

/// Converts a domain `TelemetrySample` into the wire `pb::DataPoint`, stripping unsafe
/// values when quality is not usable and preserving `ClockOrigin` + `ProtocolStatusCode`.
pub fn domain_sample_to_pb_point(sample: &TelemetrySample, detail: &str) -> pb::DataPoint {
    let q_status = match sample.quality {
        DomainDataQuality::Good => pb::data_quality::Status::Good,
        DomainDataQuality::Uncertain => pb::data_quality::Status::Uncertain,
        DomainDataQuality::BadComm => pb::data_quality::Status::BadComm,
        DomainDataQuality::BadConfig => pb::data_quality::Status::BadConfig,
        DomainDataQuality::BadData => pb::data_quality::Status::BadData,
        DomainDataQuality::BadType => pb::data_quality::Status::BadType,
        DomainDataQuality::Stale => pb::data_quality::Status::Stale,
    };
    let val = if !sample.quality.is_usable() {
        None
    } else {
        match &sample.value {
            TypedValue::F64(v) => Some(pb::data_point::Value::Float64Val(*v)),
            TypedValue::I64(v) => Some(pb::data_point::Value::Int64Val(*v)),
            TypedValue::Bool(v) => Some(pb::data_point::Value::BoolVal(*v)),
            TypedValue::Text(t) => Some(pb::data_point::Value::StringVal(
                t.safe_rendered().to_string(),
            )),
            TypedValue::Null => None,
        }
    };
    let has_src = matches!(sample.clock_origin, DomainClockOrigin::ProtocolSource);
    let clock_origin = if has_src {
        pb::ClockOrigin::ProtocolSource as i32
    } else {
        pb::ClockOrigin::GatewayIngestFallback as i32
    };
    pb::DataPoint {
        point_id: sample.tag_id.as_str().to_string(),
        source_timestamp_ns: sample.source_timestamp_ns,
        ingest_timestamp_ns: sample.ingest_timestamp_ns,
        has_source_timestamp: has_src,
        clock_origin,
        value: val,
        quality: Some(pb::DataQuality {
            status: q_status as i32,
            protocol_status_code: sample.protocol_status.0,
            detail: detail.to_string(),
        }),
        engineering_unit: sample
            .unit
            .as_ref()
            .map(|u| u.as_str().to_string())
            .unwrap_or_default(),
    }
}
