#![forbid(unsafe_code)]
//! Pure hexagonal industrial domain crate.
//!
//! Contains zero infrastructure, transport, HTTP, gRPC, database, policy-engine,
//! LLM, or protocol SDK dependencies.

pub mod analytics;
pub mod audit;
pub mod capabilities;
pub mod error;
pub mod identity;
pub mod permissions;
pub mod quality;
pub mod telemetry;
pub mod unicode;

pub use analytics::{
    AlarmHealthMetrics, EnergyIntensityInput, EnergyIntensityResult, OeeInput, OeeResult,
    compute_energy_intensity, compute_isa18_alarm_health, compute_oee,
};
pub use audit::{AuditOutcome, AuditRecord, redact_secret_fields};
pub use capabilities::{
    CapabilityFlags, EditionTier, ProtocolFamily, ProtocolMaturity, ToolRiskTier,
};
pub use error::DomainError;
pub use identity::{AssetPath, GatewayId, SiteId, SourceId, TagId, TenantId};
pub use permissions::{
    ApprovalMode, CapabilityTier, DenyReason, EngineeringLimits, PermissionDecision,
    PermissionGrant, PermissionScope, PermissionSet, RequestedAction,
};
pub use quality::{ClockOrigin, DataQuality, EngineeringUnit, ProtocolStatusCode};
pub use telemetry::{
    AlarmEvent, AssetEdge, AssetNode, DataSource, ProvenanceEnvelope, SignalTag, TelemetrySample,
    TypedValue,
};
pub use unicode::{UnicodeContext, UntrustedIndustrialText, validate_strict_identifier};
