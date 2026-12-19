#![forbid(unsafe_code)]
//! Hexagonal application core: ports, fail-closed config, structural operational safety
//! constraints, and read-only deterministic use cases.
//!
//! Community v1.0 builds independently with zero dependencies on `ee/`, databases,
//! HTTP servers, LLMs, Logto, Gatekeeper, or Sensifai Marketplace.

pub mod config;
pub mod error;
pub mod ports;
pub mod safety;
pub mod use_cases;

pub use config::{AirGapConfig, DeploymentTarget, GatewayConfig, PlatformEndpointConfig};
pub use error::AppError;
pub use ports::{
    ActuationCommand, ActuationReceipt, ActuationRequest, ActuatorPort, AuditPort, AuthMechanism,
    AuthenticationContext, AuthorizationDecision, AuthorizationQuery, CommunityEntitlementAdapter,
    ConnectorPort, EngineeringChangeKind, EntitlementPort, EntitlementSnapshot, HistorianPort,
    IdentityProviderPort, InMemoryAuditLedger, InferencePort, LocalOfflineIdentityProvider,
    NoopMeteringAdapter, OperateCommand, PolicyPort, UsageEventKind, UsageMeteringPort,
    WritePathDisabled,
};
pub use safety::{OperationalSafetyConstraint, RequestedOperation};
pub use use_cases::{
    CalculateOeeUseCase, OeeReport, ReadSnapshotRequest, ReadSnapshotResponse, ReadSnapshotUseCase,
};
