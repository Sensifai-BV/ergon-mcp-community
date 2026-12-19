use sensifai_domain::{CapabilityFlags, ProtocolFamily, SourceId, ToolRiskTier};
use serde::{Deserialize, Serialize};

use crate::AppError;

/// Explicit requested gateway operation checked against structural v1.x safety locks
/// independently of RBAC/Rego policy (§3, §4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestedOperation {
    pub tool_name: String,
    pub risk_tier: ToolRiskTier,
    pub protocol: ProtocolFamily,
    pub source_id: SourceId,
    pub tag_count: usize,
    pub requests_write_action: bool,
    pub targets_sis_zone: bool,
    pub raw_sql_requested: bool,
}

/// Non-bypassable compiled operational safety constraints.
///
/// The Rego policy engine (`PolicyPort`) can restrict access further, but can **never**
/// grant write actions, arbitrary SQL, SIS connectivity, or oversized read bursts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationalSafetyConstraint {
    pub max_snapshot_tags: usize,
    pub allow_secondary_protocols: bool,
    pub require_v1_read_only: bool,
}

impl Default for OperationalSafetyConstraint {
    fn default() -> Self {
        Self {
            max_snapshot_tags: 100,
            allow_secondary_protocols: false,
            require_v1_read_only: true,
        }
    }
}

impl OperationalSafetyConstraint {
    pub fn verify(
        &self,
        op: &RequestedOperation,
        connector_caps: &CapabilityFlags,
    ) -> Result<(), AppError> {
        if self.require_v1_read_only {
            connector_caps.ensure_v1_read_only()?;
        }
        if op.requests_write_action {
            return Err(AppError::DeniedSafetyConstraint(
                "structural v1.x read-only lock blocks all write/control operations regardless of policy"
                    .to_string(),
            ));
        }
        if op.targets_sis_zone {
            return Err(AppError::DeniedSafetyConstraint(
                "direct connection or queries targeting a Safety Instrumented System (SIS) are forbidden"
                    .to_string(),
            ));
        }
        if op.raw_sql_requested {
            return Err(AppError::DeniedSafetyConstraint(
                "arbitrary SQL execution is forbidden; only allowlisted parameterized views are allowed"
                    .to_string(),
            ));
        }
        if op.tag_count == 0 || op.tag_count > self.max_snapshot_tags {
            return Err(AppError::DeniedSafetyConstraint(format!(
                "requested tag_count {} outside bounded read window 1..={}",
                op.tag_count, self.max_snapshot_tags
            )));
        }
        op.protocol
            .validate_enabled(self.allow_secondary_protocols)?;
        Ok(())
    }
}
