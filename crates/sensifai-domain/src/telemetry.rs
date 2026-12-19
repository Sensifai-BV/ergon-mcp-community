use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    AssetPath, CapabilityFlags, ClockOrigin, DataQuality, DomainError, EngineeringUnit, GatewayId,
    ProtocolFamily, ProtocolStatusCode, SiteId, SourceId, TagId, TenantId,
    unicode::UntrustedIndustrialText,
};

/// Typed telemetry measurement value preserving explicit `Null` on bad quality.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum TypedValue {
    F64(f64),
    I64(i64),
    Bool(bool),
    Text(UntrustedIndustrialText),
    Null,
}

impl TypedValue {
    pub fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }

    pub fn as_finite_f64(&self) -> Option<f64> {
        match self {
            Self::F64(v) if v.is_finite() => Some(*v),
            _ => None,
        }
    }
}

/// Single telemetry reading binding source identity, dual timestamps, quality, and value.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TelemetrySample {
    pub tenant_id: TenantId,
    pub tag_id: TagId,
    pub source_id: SourceId,
    pub source_timestamp_ns: i64,
    pub ingest_timestamp_ns: i64,
    pub clock_origin: ClockOrigin,
    pub quality: DataQuality,
    pub protocol_status: ProtocolStatusCode,
    pub unit: Option<EngineeringUnit>,
    pub value: TypedValue,
}

impl TelemetrySample {
    /// Constructs a `TelemetrySample`, structurally enforcing data quality invariants:
    ///
    /// - Non-usable quality (`BadComm`, `BadConfig`, `BadData`, `BadType`, `Stale`) MUST carry
    ///   `TypedValue::Null` and never coerce to numeric `0` or stale numeric fallback.
    /// - `TypedValue::F64` must be finite (`!NaN && !Inf`) when marked `Good` or `Uncertain`.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        tenant_id: TenantId,
        tag_id: TagId,
        source_id: SourceId,
        source_timestamp_ns: i64,
        ingest_timestamp_ns: i64,
        clock_origin: ClockOrigin,
        quality: DataQuality,
        protocol_status: ProtocolStatusCode,
        unit: Option<EngineeringUnit>,
        value: TypedValue,
    ) -> Result<Self, DomainError> {
        if !quality.is_usable() && !value.is_null() {
            return Err(DomainError::QualityInvariantViolation {
                detail: format!(
                    "quality {:?} must carry TypedValue::Null, never coerced numeric value",
                    quality
                ),
            });
        }
        if let TypedValue::F64(v) = value
            && !v.is_finite()
        {
            return Err(DomainError::QualityInvariantViolation {
                detail: "non-finite IEEE-754 float must map to BadData + Null".to_string(),
            });
        }
        Ok(Self {
            tenant_id,
            tag_id,
            source_id,
            source_timestamp_ns,
            ingest_timestamp_ns,
            clock_origin,
            quality,
            protocol_status,
            unit,
            value,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataSource {
    pub tenant_id: TenantId,
    pub site_id: SiteId,
    pub gateway_id: GatewayId,
    pub source_id: SourceId,
    pub protocol: ProtocolFamily,
    pub endpoint: UntrustedIndustrialText,
    pub manifest_sha256: String,
    pub capabilities: CapabilityFlags,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetNode {
    pub tenant_id: TenantId,
    pub site_id: SiteId,
    pub asset_path: AssetPath,
    pub equipment_class: UntrustedIndustrialText,
    pub companion_spec_uri: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetEdge {
    pub tenant_id: TenantId,
    pub from_asset: AssetPath,
    pub to_asset: AssetPath,
    pub relation: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SignalTag {
    pub tenant_id: TenantId,
    pub tag_id: TagId,
    pub asset_path: AssetPath,
    pub source_id: SourceId,
    pub protocol_address: UntrustedIndustrialText,
    pub unit: EngineeringUnit,
    pub scale_factor: Option<f64>,
    pub scale_offset: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlarmEvent {
    pub tenant_id: TenantId,
    pub site_id: SiteId,
    pub alarm_uid: String,
    pub asset_path: AssetPath,
    pub active_ts_ns: i64,
    pub priority: u8,
    pub isa18_state: String,
    pub message: UntrustedIndustrialText,
    pub clock_skew_flagged: bool,
}

/// Mandatory cryptographic provenance attached to every analytical response.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProvenanceEnvelope {
    pub execution_id: String,
    pub engine_version: String,
    pub source_ids: Vec<SourceId>,
    pub exact_tags: Vec<TagId>,
    pub window_start_ns: i64,
    pub window_end_ns: i64,
    pub data_quality_coverage_pct: f64,
    pub payload_sha256: String,
}

impl ProvenanceEnvelope {
    #[allow(clippy::too_many_arguments)]
    pub fn build(
        execution_id: impl Into<String>,
        engine_version: impl Into<String>,
        source_ids: Vec<SourceId>,
        exact_tags: Vec<TagId>,
        window_start_ns: i64,
        window_end_ns: i64,
        data_quality_coverage_pct: f64,
        canonical_payload_bytes: &[u8],
    ) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(canonical_payload_bytes);
        Self {
            execution_id: execution_id.into(),
            engine_version: engine_version.into(),
            source_ids,
            exact_tags,
            window_start_ns,
            window_end_ns,
            data_quality_coverage_pct,
            payload_sha256: hex::encode(hasher.finalize()),
        }
    }
}
