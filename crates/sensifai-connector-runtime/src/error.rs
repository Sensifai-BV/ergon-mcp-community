//! Stage 03 runtime, isolation, TOCTOU, IPC, and supervisor lifecycle errors.

use thiserror::Error;

use sensifai_connector_proto::ConnectorContractError;
use sensifai_domain::DomainError;

use crate::state_machine::ConnectorState;

#[derive(Debug, Error)]
pub enum RuntimeError {
    #[error(transparent)]
    Contract(#[from] ConnectorContractError),

    #[error(transparent)]
    Domain(#[from] DomainError),

    #[error("symlink detected at `{0}`: refused before binary or socket access")]
    SymlinkDetected(String),

    #[error("insecure filesystem permissions or path at `{path}`: {detail}")]
    InsecurePathPermissions { path: String, detail: String },

    #[error("mandatory kernel isolation requirement unsatisfied: {0}")]
    IsolationUnavailable(String),

    #[error("illegal connector lifecycle transition for `{connector_id}`: {from:?} -> {to:?}")]
    IllegalStateTransition {
        connector_id: String,
        from: ConnectorState,
        to: ConnectorState,
    },

    #[error("connector `{0}` is quarantined pending explicit administrator intervention")]
    ConnectorQuarantined(String),

    #[error("IPC peer verification failed: {0}")]
    PeerVerificationFailed(String),

    #[error("gRPC over UDS error: {0}")]
    IpcFailed(String),

    #[error("operation timed out: {0}")]
    Timeout(String),

    #[error("network egress policy violation: {0}")]
    NetworkPolicyViolation(String),

    #[error("I/O error: {0}")]
    IoContext(String),
}
