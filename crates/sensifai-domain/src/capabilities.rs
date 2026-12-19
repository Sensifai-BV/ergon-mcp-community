use serde::{Deserialize, Serialize};

use crate::DomainError;

/// Product edition boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EditionTier {
    Community,
    Enterprise,
}

/// Risk tier recorded for every MCP tool call. R-tiers never touch the process; W-tiers
/// (ADR-016) change it and are only reachable through a customer grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ToolRiskTier {
    /// Pure discovery / status / inspection reads.
    R0ReadMetadata,
    /// Bounded live/historical telemetry reads and deterministic analytics.
    R1ReadAggregate,
    /// Read-derived reports and uncommitted draft tickets (zero side effects on OT).
    R2ReportDraft,
    /// Setpoint/parameter writes within engineering limits.
    W3BoundedWrite,
    /// Start/stop, mode changes, alarm acknowledgement.
    W4Operate,
    /// PLC logic, firmware and configuration changes.
    W5Engineer,
}

impl ToolRiskTier {
    pub fn is_write(self) -> bool {
        matches!(
            self,
            Self::W3BoundedWrite | Self::W4Operate | Self::W5Engineer
        )
    }
}

/// Supported v1.0 protocol scopes explicitly governed by owner acceptance boundaries (§6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ProtocolFamily {
    OpcUaClient,
    ModbusTcpClient,
    Mqtt311Client,
    Mqtt50Client,
    SparkplugBConsumer,
    /// Secondary protocols requiring explicit opt-in & separate acceptance before activation.
    RestOpenApiReadOnly,
    SqlAllowlistedReadOnly,
    CesmiiI3x,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ProtocolMaturity {
    /// Community v1.0 mandatory initial protocol scope (§6).
    MandatoryV1Initial,
    /// Secondary scope requiring explicit feature flag & separate acceptance gate (§6).
    SecondaryRequiresAcceptance,
}

impl ProtocolFamily {
    pub fn maturity(self) -> ProtocolMaturity {
        match self {
            Self::OpcUaClient
            | Self::ModbusTcpClient
            | Self::Mqtt311Client
            | Self::Mqtt50Client
            | Self::SparkplugBConsumer => ProtocolMaturity::MandatoryV1Initial,
            Self::RestOpenApiReadOnly | Self::SqlAllowlistedReadOnly | Self::CesmiiI3x => {
                ProtocolMaturity::SecondaryRequiresAcceptance
            }
        }
    }

    pub fn validate_enabled(self, allow_secondary: bool) -> Result<(), DomainError> {
        if self.maturity() == ProtocolMaturity::SecondaryRequiresAcceptance && !allow_secondary {
            return Err(DomainError::UnsupportedProtocolScope {
                detail: format!(
                    "{:?} is a secondary protocol requiring separate acceptance before enabling",
                    self
                ),
            });
        }
        Ok(())
    }
}

/// Read-only structural capability flags advertised by connectors.
///
/// Write capabilities cannot be enabled in v1.x; the private boolean `write_locked_false`
/// preserves the structural invariant while `validate_v1_read_only` checks incoming negotiation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityFlags {
    pub supports_browse: bool,
    pub supports_subscribe: bool,
    pub supports_history: bool,
    pub supports_aggregates: bool,
    pub supports_alarms: bool,
    pub supports_tls: bool,
    pub supports_metadata_units: bool,
    /// Must remain `false` for all v1.x builds and runtime negotiations.
    pub supports_controlled_write: bool,
}

impl CapabilityFlags {
    pub fn read_only_default() -> Self {
        Self {
            supports_browse: true,
            supports_subscribe: true,
            supports_history: false,
            supports_aggregates: false,
            supports_alarms: false,
            supports_tls: true,
            supports_metadata_units: true,
            supports_controlled_write: false,
        }
    }

    /// Structural v1.x safety gate. Fails closed if any connector claims write support.
    pub fn ensure_v1_read_only(&self) -> Result<(), DomainError> {
        if self.supports_controlled_write {
            return Err(DomainError::WriteCapabilityForbidden {
                detail: "supports_controlled_write=true is forbidden in v1.x read-only releases"
                    .to_string(),
            });
        }
        Ok(())
    }
}
