use std::sync::Arc;

use sensifai_domain::{
    AssetPath, AuditOutcome, AuditRecord, ClockOrigin, DataQuality, OeeInput, OeeResult,
    ProtocolFamily, ProtocolStatusCode, ProvenanceEnvelope, SourceId, TagId, TelemetrySample,
    ToolRiskTier, TypedValue, compute_oee,
};
use serde::{Deserialize, Serialize};

use crate::{
    AppError, AuditPort, AuthenticationContext, AuthorizationQuery, ConnectorPort,
    IdentityProviderPort, OperationalSafetyConstraint, PolicyPort, RequestedOperation,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadSnapshotRequest {
    pub credential_token: String,
    pub asset_path: AssetPath,
    pub source_id: SourceId,
    pub protocol: ProtocolFamily,
    pub tags: Vec<TagId>,
    pub requests_write_action: bool,
    pub targets_sis_zone: bool,
    pub raw_sql_requested: bool,
    pub now_ns: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReadSnapshotResponse {
    pub samples: Vec<TelemetrySample>,
    pub provenance: ProvenanceEnvelope,
}

/// Orchestrates authenticated, policy-evaluated, safety-constrained, and audited live snapshot reads.
///
/// Structurally excludes any `InferencePort` / LLM call on the hot path (§8).
pub struct ReadSnapshotUseCase {
    identity: Arc<dyn IdentityProviderPort>,
    policy: Arc<dyn PolicyPort>,
    audit: Arc<dyn AuditPort>,
    safety: OperationalSafetyConstraint,
}

impl ReadSnapshotUseCase {
    pub fn new(
        identity: Arc<dyn IdentityProviderPort>,
        policy: Arc<dyn PolicyPort>,
        audit: Arc<dyn AuditPort>,
        safety: OperationalSafetyConstraint,
    ) -> Self {
        Self {
            identity,
            policy,
            audit,
            safety,
        }
    }

    pub async fn execute(
        &self,
        connector: &dyn ConnectorPort,
        req: ReadSnapshotRequest,
    ) -> Result<ReadSnapshotResponse, AppError> {
        let auth = self.identity.authenticate(&req.credential_token).await?;

        let op = RequestedOperation {
            tool_name: "read_live_snapshot".to_string(),
            risk_tier: ToolRiskTier::R1ReadAggregate,
            protocol: req.protocol,
            source_id: req.source_id.clone(),
            tag_count: req.tags.len(),
            requests_write_action: req.requests_write_action,
            targets_sis_zone: req.targets_sis_zone,
            raw_sql_requested: req.raw_sql_requested,
        };

        // Always enforce structural operational safety BEFORE/INDEPENDENTLY of Rego (§3)
        if let Err(err) = self.safety.verify(&op, connector.capabilities()) {
            self.record_audit(
                &auth.tenant_id,
                req.now_ns,
                &auth.caller_sub,
                "read_live_snapshot",
                &req.asset_path,
                AuditOutcome::DeniedSafetyInvariant,
                &err.to_string(),
            )?;
            return Err(err);
        }

        let query = AuthorizationQuery {
            auth: auth.clone(),
            tool_name: "read_live_snapshot".to_string(),
            risk_tier: ToolRiskTier::R1ReadAggregate,
            asset_path: req.asset_path.clone(),
            source_id: req.source_id.clone(),
            requested_tag_count: req.tags.len(),
            read_only_mode: true,
        };

        let decision = self.policy.authorize(&query)?;
        if !decision.allowed || req.tags.len() > decision.effective_tag_limit {
            let reason = if !decision.allowed {
                decision.reason.clone()
            } else {
                format!(
                    "requested {} tags exceeds policy budget {}",
                    req.tags.len(),
                    decision.effective_tag_limit
                )
            };
            self.record_audit(
                &auth.tenant_id,
                req.now_ns,
                &auth.caller_sub,
                "read_live_snapshot",
                &req.asset_path,
                AuditOutcome::DeniedPolicy,
                &reason,
            )?;
            return Err(AppError::ForbiddenByPolicy {
                bundle_version: decision.bundle_version,
                reason,
            });
        }

        let (samples, outcome, detail_msg) =
            match connector.read_batch(&auth.tenant_id, &req.tags).await {
                Ok(s) => {
                    let usable_count = s.iter().filter(|sample| sample.quality.is_good()).count();
                    let cov = if s.is_empty() {
                        0.0
                    } else {
                        (usable_count as f64) * 100.0 / (s.len() as f64)
                    };
                    (
                        s,
                        AuditOutcome::Allowed,
                        format!("read {} samples ({:.1}% Good)", req.tags.len(), cov),
                    )
                }
                Err(err) => {
                    // Disconnected connector maps safely to BAD_COMM + Null, NEVER 0.0
                    let degraded: Result<Vec<TelemetrySample>, _> = req
                        .tags
                        .iter()
                        .map(|tag| {
                            TelemetrySample::new(
                                auth.tenant_id.clone(),
                                tag.clone(),
                                req.source_id.clone(),
                                req.now_ns,
                                req.now_ns,
                                ClockOrigin::GatewayIngestFallback,
                                DataQuality::BadComm,
                                ProtocolStatusCode(0x8000_0000),
                                None,
                                TypedValue::Null,
                            )
                        })
                        .collect();
                    (degraded?, AuditOutcome::UpstreamBadComm, err.to_string())
                }
            };

        let usable_count = samples.iter().filter(|s| s.quality.is_good()).count();
        let coverage = if samples.is_empty() {
            0.0
        } else {
            (usable_count as f64) * 100.0 / (samples.len() as f64)
        };
        let min_ts = samples
            .iter()
            .map(|s| s.source_timestamp_ns)
            .min()
            .unwrap_or(req.now_ns);
        let max_ts = samples
            .iter()
            .map(|s| s.source_timestamp_ns)
            .max()
            .unwrap_or(req.now_ns);

        let payload_bytes = serde_json::to_vec(&samples).unwrap_or_default();
        let provenance = ProvenanceEnvelope::build(
            format!("exec-{}", req.now_ns),
            env!("CARGO_PKG_VERSION"),
            vec![req.source_id],
            req.tags,
            min_ts,
            max_ts,
            coverage,
            &payload_bytes,
        );

        self.record_audit(
            &auth.tenant_id,
            req.now_ns,
            &auth.caller_sub,
            "read_live_snapshot",
            &req.asset_path,
            outcome,
            &detail_msg,
        )?;

        Ok(ReadSnapshotResponse {
            samples,
            provenance,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn record_audit(
        &self,
        tenant_id: &sensifai_domain::TenantId,
        now_ns: i64,
        caller_sub: &str,
        tool_name: &str,
        asset_path: &AssetPath,
        outcome: AuditOutcome,
        detail: &str,
    ) -> Result<(), AppError> {
        let existing = self.audit.records()?;
        let seq = (existing.len() as u64) + 1;
        let prev = existing
            .last()
            .map(|r| r.record_sha256.clone())
            .unwrap_or_else(|| AuditRecord::GENESIS_HASH.to_string());
        let rec = AuditRecord::seal(
            tenant_id.clone(),
            seq,
            prev,
            now_ns,
            caller_sub,
            tool_name,
            ToolRiskTier::R1ReadAggregate,
            vec![asset_path.clone()],
            self.policy.bundle_version(),
            outcome,
            detail,
        );
        self.audit.append(rec)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OeeReport {
    pub result: OeeResult,
    pub provenance: ProvenanceEnvelope,
}

/// Deterministic OEE calculation use case requiring policy authorization & provenance.
pub struct CalculateOeeUseCase {
    policy: Arc<dyn PolicyPort>,
}

impl CalculateOeeUseCase {
    pub fn new(policy: Arc<dyn PolicyPort>) -> Self {
        Self { policy }
    }

    pub fn execute(
        &self,
        auth: AuthenticationContext,
        asset_path: AssetPath,
        source_id: SourceId,
        input: OeeInput,
        now_ns: i64,
    ) -> Result<OeeReport, AppError> {
        let query = AuthorizationQuery {
            auth,
            tool_name: "calculate_oee".to_string(),
            risk_tier: ToolRiskTier::R1ReadAggregate,
            asset_path,
            source_id: source_id.clone(),
            requested_tag_count: 1,
            read_only_mode: true,
        };
        let decision = self.policy.authorize(&query)?;
        if !decision.allowed {
            return Err(AppError::ForbiddenByPolicy {
                bundle_version: decision.bundle_version,
                reason: decision.reason,
            });
        }
        let result = compute_oee(input)?;
        let bytes = serde_json::to_vec(&result).unwrap_or_default();
        let provenance = ProvenanceEnvelope::build(
            format!("oee-{now_ns}"),
            env!("CARGO_PKG_VERSION"),
            vec![source_id],
            vec![],
            now_ns,
            now_ns,
            100.0,
            &bytes,
        );
        Ok(OeeReport { result, provenance })
    }
}
