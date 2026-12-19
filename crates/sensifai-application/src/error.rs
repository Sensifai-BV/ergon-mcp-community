use thiserror::Error;

use sensifai_connector_proto::ConnectorContractError;
use sensifai_domain::DomainError;

#[derive(Debug, Error)]
pub enum AppError {
    #[error(transparent)]
    Domain(#[from] DomainError),

    #[error(transparent)]
    ConnectorContract(#[from] ConnectorContractError),

    #[error("authentication failed (fail-closed): {0}")]
    Unauthenticated(String),

    #[error("authorization denied by policy ({bundle_version}): {reason}")]
    ForbiddenByPolicy {
        bundle_version: String,
        reason: String,
    },

    #[error("denied by structural operational safety constraint: {0}")]
    DeniedSafetyConstraint(String),

    #[error("invalid fail-closed gateway configuration: {0}")]
    InvalidConfiguration(String),

    #[error("policy evaluation failure (fail-closed): {0}")]
    PolicyError(String),

    #[error("connector error (quality mapped safely to BAD_COMM): {0}")]
    ConnectorUnavailable(String),

    #[error("audit ledger failure: {0}")]
    AuditFailure(String),
}
