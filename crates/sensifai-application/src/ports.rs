use std::collections::{BTreeMap, HashSet};
use std::sync::Mutex;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use sensifai_connector_proto::{ConnectorManifest, TransportProfile};
use sensifai_domain::{
    AssetPath, AuditRecord, CapabilityFlags, EditionTier, SourceId, TagId, TelemetrySample,
    TenantId, ToolRiskTier,
};

use crate::AppError;

/// Verified identity issued exclusively by `IdentityProviderPort` prior to authorization (§3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuthMechanism {
    LocalOfflineRbac,
    VerifiedOidc,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthenticationContext {
    pub caller_sub: String,
    pub mechanism: AuthMechanism,
    pub tenant_id: TenantId,
    pub allowed_site: String,
    pub roles: Vec<String>,
}

/// Deterministic input to `PolicyPort`. Contains zero LLM state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationQuery {
    pub auth: AuthenticationContext,
    pub tool_name: String,
    pub risk_tier: ToolRiskTier,
    pub asset_path: AssetPath,
    pub source_id: SourceId,
    pub requested_tag_count: usize,
    /// Always `true` in v1.x; exposed explicitly so Rego rules can assert read-only posture.
    pub read_only_mode: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationDecision {
    pub allowed: bool,
    pub reason: String,
    pub bundle_version: String,
    pub bundle_sha256: String,
    pub effective_tag_limit: usize,
}

/// Outbound port for read-only connector execution.
#[async_trait]
pub trait ConnectorPort: Send + Sync {
    fn source_id(&self) -> &SourceId;
    fn transport_profile(&self) -> &TransportProfile;
    fn manifest(&self) -> &ConnectorManifest;
    fn capabilities(&self) -> &CapabilityFlags;

    async fn read_batch(
        &self,
        tenant_id: &TenantId,
        tags: &[TagId],
    ) -> Result<Vec<TelemetrySample>, AppError>;

    async fn diagnose(&self) -> Result<(bool, String), AppError>;
}

/// Outbound port for local/federated historian reads (production DB adapter deferred to Stage 03+).
#[async_trait]
pub trait HistorianPort: Send + Sync {
    async fn query_series(
        &self,
        tenant_id: &TenantId,
        tags: &[TagId],
        start_ns: i64,
        end_ns: i64,
        max_buckets: usize,
    ) -> Result<Vec<TelemetrySample>, AppError>;
}

/// Deterministic, offline policy decision point (PDP) port.
pub trait PolicyPort: Send + Sync {
    fn bundle_version(&self) -> &str;
    fn bundle_sha256(&self) -> &str;
    fn authorize(&self, query: &AuthorizationQuery) -> Result<AuthorizationDecision, AppError>;
}

/// Tamper-evident audit sink port.
pub trait AuditPort: Send + Sync {
    fn append(&self, record: AuditRecord) -> Result<(), AppError>;
    fn records(&self) -> Result<Vec<AuditRecord>, AppError>;
}

/// Identity authentication port (`LocalOfflineIdentityProvider` for CE; optional OIDC/Logto adapter).
#[async_trait]
pub trait IdentityProviderPort: Send + Sync {
    async fn authenticate(
        &self,
        bearer_or_local_token: &str,
    ) -> Result<AuthenticationContext, AppError>;
}

/// Commercial entitlement port (`CommunityEntitlementAdapter` offline; optional Gatekeeper/Ed25519 EE adapter).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntitlementSnapshot {
    pub edition: EditionTier,
    pub enabled_feature_flags: HashSet<String>,
    pub offline_grace_active: bool,
}

pub trait EntitlementPort: Send + Sync {
    fn current_entitlements(&self) -> Result<EntitlementSnapshot, AppError>;
}

/// Optional async usage metering port (never billed per raw telemetry sample; never blocks OT reads).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum UsageEventKind {
    McpToolCallCompleted,
    DeterministicReportGenerated,
}

#[async_trait]
pub trait UsageMeteringPort: Send + Sync {
    async fn record_usage_async(
        &self,
        tenant_id: &TenantId,
        kind: UsageEventKind,
        units: u64,
    ) -> Result<(), AppError>;
}

/// Optional post-computation explanation/drafting inference port (BYOM / local / optional LiteLLM).
/// Structurally excluded from primary telemetry reads and authorization decisions.
#[async_trait]
pub trait InferencePort: Send + Sync {
    async fn summarize_evidence(&self, evidence_json_envelope: &str) -> Result<String, AppError>;
}

/// Built-in local RBAC token authenticator requiring zero cloud connectivity (Community baseline).
pub struct LocalOfflineIdentityProvider {
    principals: BTreeMap<String, AuthenticationContext>,
}

impl LocalOfflineIdentityProvider {
    pub fn new(principals: BTreeMap<String, AuthenticationContext>) -> Self {
        Self { principals }
    }
}

#[async_trait]
impl IdentityProviderPort for LocalOfflineIdentityProvider {
    async fn authenticate(&self, token: &str) -> Result<AuthenticationContext, AppError> {
        self.principals
            .get(token)
            .cloned()
            .ok_or_else(|| AppError::Unauthenticated("unknown or missing local credential".into()))
    }
}

/// Built-in Apache-2.0 Community entitlement provider (zero cloud/Gatekeeper dependency).
pub struct CommunityEntitlementAdapter;

impl EntitlementPort for CommunityEntitlementAdapter {
    fn current_entitlements(&self) -> Result<EntitlementSnapshot, AppError> {
        Ok(EntitlementSnapshot {
            edition: EditionTier::Community,
            enabled_feature_flags: HashSet::from([
                "ce.read_only_gateway".to_string(),
                "ce.local_rbac".to_string(),
                "ce.deterministic_analytics".to_string(),
            ]),
            offline_grace_active: false,
        })
    }
}

/// No-op local metering adapter for air-gapped & Community deployments.
pub struct NoopMeteringAdapter;

#[async_trait]
impl UsageMeteringPort for NoopMeteringAdapter {
    async fn record_usage_async(
        &self,
        _tenant_id: &TenantId,
        _kind: UsageEventKind,
        _units: u64,
    ) -> Result<(), AppError> {
        Ok(())
    }
}

/// Deterministic in-memory hash-chained audit ledger for Stage 02 verification & testing.
#[derive(Default)]
pub struct InMemoryAuditLedger {
    records: Mutex<Vec<AuditRecord>>,
}

impl InMemoryAuditLedger {
    pub fn verify_chain(&self) -> Result<bool, AppError> {
        let guard = self
            .records
            .lock()
            .map_err(|_| AppError::AuditFailure("mutex poisoned".into()))?;
        let mut expected_prev = AuditRecord::GENESIS_HASH.to_string();
        for (idx, rec) in guard.iter().enumerate() {
            if rec.seq_no != (idx as u64) + 1 || rec.prev_sha256 != expected_prev {
                return Ok(false);
            }
            let recomputed = AuditRecord::seal(
                rec.tenant_id.clone(),
                rec.seq_no,
                rec.prev_sha256.clone(),
                rec.timestamp_ns,
                rec.caller_sub.clone(),
                rec.tool_name.clone(),
                rec.risk_tier,
                rec.target_assets.clone(),
                rec.policy_bundle_version.clone(),
                rec.outcome,
                &rec.detail_redacted,
            );
            if recomputed.record_sha256 != rec.record_sha256 {
                return Ok(false);
            }
            expected_prev = rec.record_sha256.clone();
        }
        Ok(true)
    }
}

impl AuditPort for InMemoryAuditLedger {
    fn append(&self, record: AuditRecord) -> Result<(), AppError> {
        let mut guard = self
            .records
            .lock()
            .map_err(|_| AppError::AuditFailure("mutex poisoned".into()))?;
        guard.push(record);
        Ok(())
    }

    fn records(&self) -> Result<Vec<AuditRecord>, AppError> {
        let guard = self
            .records
            .lock()
            .map_err(|_| AppError::AuditFailure("mutex poisoned".into()))?;
        Ok(guard.clone())
    }
}

// ---------------------------------------------------------------------------------------------
// Write path (ADR-016). The gateway decides *whether* an action may run; an `ActuatorPort`
// performs it. Until connector write RPCs and the safety case exist, the only production
// adapter is `WritePathDisabled`, which refuses every command.
// ---------------------------------------------------------------------------------------------

/// Equipment command for the `Operate` tier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "command")]
pub enum OperateCommand {
    Start,
    Stop,
    Reset,
    SetMode { mode: String },
    AcknowledgeAlarm { alarm_id: String },
}

/// Kind of change for the `Engineer` tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineeringChangeKind {
    PlcLogic,
    Firmware,
    Configuration,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "type")]
pub enum ActuationCommand {
    WriteSetpoint {
        tag: TagId,
        value: f64,
    },
    Operate(OperateCommand),
    EngineeringChange {
        kind: EngineeringChangeKind,
        artifact_sha256: String,
        description: String,
    },
}

/// A fully authorised action handed to the actuator.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActuationRequest {
    pub action_id: String,
    pub tenant_id: TenantId,
    pub asset_path: AssetPath,
    pub source_id: SourceId,
    pub command: ActuationCommand,
    pub requested_by: String,
    pub approved_by: Vec<String>,
    pub grant_id: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActuationReceipt {
    pub detail: String,
}

#[async_trait]
pub trait ActuatorPort: Send + Sync {
    async fn execute(&self, request: &ActuationRequest) -> Result<ActuationReceipt, AppError>;
}

/// Default actuator: refuses every command. Writes stay impossible until the connector write
/// path, the hazard analysis and the counsel review required by ADR-016 are complete.
pub struct WritePathDisabled;

#[async_trait]
impl ActuatorPort for WritePathDisabled {
    async fn execute(&self, _request: &ActuationRequest) -> Result<ActuationReceipt, AppError> {
        Err(AppError::DeniedSafetyConstraint(
            "the write path is not enabled in this build (ADR-016: connector write RPCs, hazard \
             analysis and counsel review pending)"
                .to_string(),
        ))
    }
}
