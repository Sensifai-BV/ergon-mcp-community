use thiserror::Error;

/// Errors enforced by pure industrial domain invariants.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DomainError {
    #[error("invalid identifier `{field}`: {reason}")]
    InvalidIdentifier { field: &'static str, reason: String },

    #[error("forbidden Unicode control or bidi character U+{codepoint:04X} in `{field}`")]
    ForbiddenUnicodeControl { field: &'static str, codepoint: u32 },

    #[error("structural write capability forbidden in v1.x: {detail}")]
    WriteCapabilityForbidden { detail: String },

    #[error("invalid quality invariant: {detail}")]
    QualityInvariantViolation { detail: String },

    #[error("incompatible engineering units: `{left}` vs `{right}`")]
    IncompatibleUnits { left: String, right: String },

    #[error("INSUFFICIENT_EVIDENCE: {reason}")]
    InsufficientEvidence { reason: String },

    #[error("protocol scope blocked in current maturity state: {detail}")]
    UnsupportedProtocolScope { detail: String },
}
