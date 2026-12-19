use serde::{Deserialize, Serialize};

use crate::{DomainError, EngineeringUnit};

/// Deterministic OEE inputs verified against domain bounds.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct OeeInput {
    pub planned_sec: f64,
    pub run_sec: f64,
    pub ideal_cycle_sec: f64,
    pub total_count: i64,
    pub good_count: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct OeeResult {
    pub availability: f64,
    pub performance: f64,
    pub quality: f64,
    pub oee: f64,
}

/// Deterministic `OEE = Availability * Performance * Quality`.
///
/// Fails closed (`InsufficientEvidence`) on non-positive production schedule/counts,
/// invalid `NaN`/`Inf`, or `good_count > total_count`.
pub fn compute_oee(input: OeeInput) -> Result<OeeResult, DomainError> {
    if !input.planned_sec.is_finite()
        || !input.run_sec.is_finite()
        || !input.ideal_cycle_sec.is_finite()
        || input.planned_sec <= 0.0
        || input.run_sec <= 0.0
        || input.ideal_cycle_sec <= 0.0
        || input.total_count <= 0
        || input.good_count < 0
        || input.good_count > input.total_count
    {
        return Err(DomainError::InsufficientEvidence {
            reason: "invalid OEE inputs: schedule, run_sec, ideal_cycle_sec, total_count must be positive finite values and 0 <= good_count <= total_count".to_string(),
        });
    }

    let availability = input.run_sec / input.planned_sec;
    let performance = (input.ideal_cycle_sec * (input.total_count as f64)) / input.run_sec;
    let quality = (input.good_count as f64) / (input.total_count as f64);
    let oee = availability * performance * quality;

    Ok(OeeResult {
        availability,
        performance,
        quality,
        oee,
    })
}

/// Deterministic energy intensity with mandatory unit-compatibility check.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EnergyIntensityInput {
    pub energy_consumed: f64,
    pub energy_unit: EngineeringUnit,
    pub output_quantity: f64,
    pub expected_energy_unit: EngineeringUnit,
    pub good_quality_coverage_pct: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EnergyIntensityResult {
    pub intensity_per_unit: f64,
    pub energy_unit: EngineeringUnit,
}

/// Requires compatible units, positive finite output, and >= 90% good-quality sample coverage.
pub fn compute_energy_intensity(
    input: &EnergyIntensityInput,
) -> Result<EnergyIntensityResult, DomainError> {
    input
        .energy_unit
        .ensure_compatible(&input.expected_energy_unit)?;
    if input.good_quality_coverage_pct < 90.0 {
        return Err(DomainError::InsufficientEvidence {
            reason: format!(
                "data quality coverage {:.2}% below 90.0% minimum threshold",
                input.good_quality_coverage_pct
            ),
        });
    }
    if !input.energy_consumed.is_finite()
        || !input.output_quantity.is_finite()
        || input.energy_consumed < 0.0
        || input.output_quantity <= 0.0
    {
        return Err(DomainError::InsufficientEvidence {
            reason: "invalid energy or production output inputs".to_string(),
        });
    }

    Ok(EnergyIntensityResult {
        intensity_per_unit: input.energy_consumed / input.output_quantity,
        energy_unit: input.energy_unit.clone(),
    })
}

/// ISA-18.2 alarm rate health metrics (alerts/10-min operator window vs. standard <= 1..2 benchmark).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct AlarmHealthMetrics {
    pub alarms_per_10min: f64,
    pub flood_detected: bool,
}

pub fn compute_isa18_alarm_health(
    alarm_count: u64,
    window_minutes: f64,
) -> Result<AlarmHealthMetrics, DomainError> {
    if !window_minutes.is_finite() || window_minutes <= 0.0 {
        return Err(DomainError::InsufficientEvidence {
            reason: "window_minutes must be finite and positive".to_string(),
        });
    }
    let rate_10m = (alarm_count as f64) * (10.0 / window_minutes);
    Ok(AlarmHealthMetrics {
        alarms_per_10min: rate_10m,
        // ANSI/ISA-18.2 alarm flood threshold: > 10 annunciated alarms per 10-minute window
        flood_detected: rate_10m > 10.0,
    })
}
