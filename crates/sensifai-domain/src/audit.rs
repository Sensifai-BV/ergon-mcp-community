use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{AssetPath, TenantId, ToolRiskTier};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuditOutcome {
    Allowed,
    DeniedPolicy,
    DeniedSafetyInvariant,
    DeniedAuth,
    InsufficientEvidence,
    UpstreamBadComm,
    /// Denied by the customer's permission grants (ADR-016).
    DeniedPermission,
    /// Allowed by a grant, waiting for human approval.
    PendingApproval,
    /// One approval recorded; more may be needed.
    ApprovalRecorded,
    ApprovalRejected,
    ApprovalExpired,
    /// A write-tier action reached the actuator and succeeded.
    Executed,
    ExecutionFailed,
    /// Permission set replaced or kill switch changed (dashboard action).
    AdminChange,
}

/// Append-only SHA-256 hash-chained audit record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecord {
    pub tenant_id: TenantId,
    pub seq_no: u64,
    pub prev_sha256: String,
    pub record_sha256: String,
    pub timestamp_ns: i64,
    pub caller_sub: String,
    pub tool_name: String,
    pub risk_tier: ToolRiskTier,
    pub target_assets: Vec<AssetPath>,
    pub policy_bundle_version: String,
    pub outcome: AuditOutcome,
    pub detail_redacted: String,
}

impl AuditRecord {
    pub const GENESIS_HASH: &'static str =
        "0000000000000000000000000000000000000000000000000000000000000000";

    #[allow(clippy::too_many_arguments)]
    pub fn seal(
        tenant_id: TenantId,
        seq_no: u64,
        prev_sha256: impl Into<String>,
        timestamp_ns: i64,
        caller_sub: impl Into<String>,
        tool_name: impl Into<String>,
        risk_tier: ToolRiskTier,
        target_assets: Vec<AssetPath>,
        policy_bundle_version: impl Into<String>,
        outcome: AuditOutcome,
        detail: &str,
    ) -> Self {
        let prev = prev_sha256.into();
        let caller = caller_sub.into();
        let tool = tool_name.into();
        let bundle = policy_bundle_version.into();
        let detail_redacted = redact_secret_fields(detail);

        let mut hasher = Sha256::new();
        hasher.update(tenant_id.as_str().as_bytes());
        hasher.update(seq_no.to_le_bytes());
        hasher.update(prev.as_bytes());
        hasher.update(timestamp_ns.to_le_bytes());
        hasher.update(caller.as_bytes());
        hasher.update(tool.as_bytes());
        hasher.update(bundle.as_bytes());
        for a in &target_assets {
            hasher.update(a.as_str().as_bytes());
        }
        hasher.update(format!("{outcome:?}").as_bytes());
        hasher.update(detail_redacted.as_bytes());

        Self {
            tenant_id,
            seq_no,
            prev_sha256: prev,
            record_sha256: hex::encode(hasher.finalize()),
            timestamp_ns,
            caller_sub: caller,
            tool_name: tool,
            risk_tier,
            target_assets,
            policy_bundle_version: bundle,
            outcome,
            detail_redacted,
        }
    }
}

/// Redacts common credential tokens / connection secrets before audit logging.
pub fn redact_secret_fields(input: &str) -> String {
    let mut out = input.to_string();
    for marker in [
        "LITELLM_MASTER_KEY=",
        "X-API-Key=",
        "Bearer ",
        "password=",
        "secret=",
        "token=",
    ] {
        if let Some(pos) = out.find(marker) {
            let start = pos + marker.len();
            let end = out[start..]
                .find([' ', ';', '&', '\n', '"'])
                .map(|o| start + o)
                .unwrap_or(out.len());
            out.replace_range(start..end, "[REDACTED]");
        }
    }
    out
}
