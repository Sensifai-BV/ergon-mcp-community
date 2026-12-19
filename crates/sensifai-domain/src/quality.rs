use serde::{Deserialize, Serialize};

use crate::{DomainError, unicode::validate_strict_identifier};

/// Canonical industrial sample quality classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DataQuality {
    Good,
    Uncertain,
    BadComm,
    BadConfig,
    BadData,
    BadType,
    Stale,
}

impl DataQuality {
    /// Returns `true` only when the measurement value is known valid (`Good`).
    pub fn is_good(self) -> bool {
        matches!(self, Self::Good)
    }

    /// Returns `true` when reading is usable (`Good` or `Uncertain`), never coercing bad states.
    pub fn is_usable(self) -> bool {
        matches!(self, Self::Good | Self::Uncertain)
    }
}

/// Preserves whether the timestamp originated at the PLC/field device or at Gateway ingest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ClockOrigin {
    /// Timestamp originated from the OT device / OPC UA server source timestamp.
    ProtocolSource,
    /// Protocol (such as Modbus TCP) does not emit timestamps; stamped by Gateway on receipt.
    GatewayIngestFallback,
}

/// Raw protocol-specific numeric/symbolic status code (e.g., OPC UA `StatusCode` `u32`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProtocolStatusCode(pub u32);

/// Standardized UCUM-compatible engineering unit identifier.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EngineeringUnit(String);

impl EngineeringUnit {
    /// Creates an engineering unit identifier (e.g., `degC`, `kWh`, `bar`, `pcs/min`).
    pub fn new(raw: impl AsRef<str>) -> Result<Self, DomainError> {
        let s = validate_strict_identifier("engineering_unit", raw.as_ref(), 32)?;
        Ok(Self(s))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Enforces exact unit compatibility before mathematical aggregation.
    pub fn ensure_compatible(&self, other: &Self) -> Result<(), DomainError> {
        if self != other {
            return Err(DomainError::IncompatibleUnits {
                left: self.0.clone(),
                right: other.0.clone(),
            });
        }
        Ok(())
    }
}
