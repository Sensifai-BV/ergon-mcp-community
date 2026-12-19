use sensifai_domain::{
    ClockOrigin, DataQuality, ProtocolStatusCode, SourceId, TelemetrySample, TenantId, TypedValue,
};

use crate::ModbusMapError;
use crate::schema::{ModbusValueType, ValidatedModbusPoint, WordByteOrder};

const STATUS_OK: ProtocolStatusCode = ProtocolStatusCode(0);
const STATUS_BAD_DATA: ProtocolStatusCode = ProtocolStatusCode(0x8003_0000);
const STATUS_BAD_TYPE: ProtocolStatusCode = ProtocolStatusCode(0x8004_0000);

/// Reorders two 16-bit Modbus wire registers into big-endian 4-byte sequence `[b0, b1, b2, b3]`.
pub fn reorder_bytes_4(regs: [u16; 2], order: WordByteOrder) -> [u8; 4] {
    let [r0_hi, r0_lo] = regs[0].to_be_bytes();
    let [r1_hi, r1_lo] = regs[1].to_be_bytes();
    match order {
        WordByteOrder::Abcd => [r0_hi, r0_lo, r1_hi, r1_lo],
        WordByteOrder::Cdab => [r1_hi, r1_lo, r0_hi, r0_lo],
        WordByteOrder::Badc => [r0_lo, r0_hi, r1_lo, r1_hi],
        WordByteOrder::Dcba => [r1_lo, r1_hi, r0_lo, r0_hi],
    }
}

/// Reorders four 16-bit Modbus wire registers into big-endian 8-byte sequence `[b0..b7]`.
pub fn reorder_bytes_8(regs: [u16; 4], order: WordByteOrder) -> [u8; 8] {
    let [r0_hi, r0_lo] = regs[0].to_be_bytes();
    let [r1_hi, r1_lo] = regs[1].to_be_bytes();
    let [r2_hi, r2_lo] = regs[2].to_be_bytes();
    let [r3_hi, r3_lo] = regs[3].to_be_bytes();
    match order {
        WordByteOrder::Abcd => [r0_hi, r0_lo, r1_hi, r1_lo, r2_hi, r2_lo, r3_hi, r3_lo],
        WordByteOrder::Cdab => [r3_hi, r3_lo, r2_hi, r2_lo, r1_hi, r1_lo, r0_hi, r0_lo],
        WordByteOrder::Badc => [r0_lo, r0_hi, r1_lo, r1_hi, r2_lo, r2_hi, r3_lo, r3_hi],
        WordByteOrder::Dcba => [r3_lo, r3_hi, r2_lo, r2_hi, r1_lo, r1_hi, r0_lo, r0_hi],
    }
}

fn reorder_u16(reg: u16, order: WordByteOrder) -> u16 {
    match order {
        WordByteOrder::Abcd | WordByteOrder::Cdab => reg,
        WordByteOrder::Badc | WordByteOrder::Dcba => reg.swap_bytes(),
    }
}

/// Constructs a fail-closed failure sample carrying `TypedValue::Null`.
pub fn failure_sample(
    point: &ValidatedModbusPoint,
    source_id: &SourceId,
    tenant_id: &TenantId,
    ingest_timestamp_ns: i64,
    quality: DataQuality,
    protocol_status: ProtocolStatusCode,
) -> Result<TelemetrySample, ModbusMapError> {
    TelemetrySample::new(
        tenant_id.clone(),
        point.tag_id.clone(),
        source_id.clone(),
        ingest_timestamp_ns,
        ingest_timestamp_ns,
        ClockOrigin::GatewayIngestFallback,
        quality,
        protocol_status,
        point.unit.clone(),
        TypedValue::Null,
    )
    .map_err(ModbusMapError::Domain)
}

/// Decodes raw 16-bit register words into a domain `TelemetrySample`.
///
/// Never panics on malformed/truncated PDU slices and never silently coerces `NaN`/`Inf`
/// floats into numbers: any length mismatch or non-finite value yields `DataQuality::BadData`
/// + `TypedValue::Null`.
pub fn decode_registers_to_sample(
    point: &ValidatedModbusPoint,
    raw_regs: &[u16],
    source_id: &SourceId,
    tenant_id: &TenantId,
    ingest_timestamp_ns: i64,
) -> Result<TelemetrySample, ModbusMapError> {
    if point.function.is_bit_area() {
        return failure_sample(
            point,
            source_id,
            tenant_id,
            ingest_timestamp_ns,
            DataQuality::BadConfig,
            STATUS_BAD_TYPE,
        );
    }
    if raw_regs.len() != usize::from(point.slot_count()) {
        return failure_sample(
            point,
            source_id,
            tenant_id,
            ingest_timestamp_ns,
            DataQuality::BadData,
            STATUS_BAD_DATA,
        );
    }

    let decoded: Option<(TypedValue, f64)> = match point.value_type {
        ModbusValueType::Bool => {
            let w = reorder_u16(raw_regs[0], point.byte_order);
            let b = match point.bit_offset {
                Some(bit) if bit <= 15 => ((w >> bit) & 1) == 1,
                Some(_) => {
                    return failure_sample(
                        point,
                        source_id,
                        tenant_id,
                        ingest_timestamp_ns,
                        DataQuality::BadConfig,
                        STATUS_BAD_DATA,
                    );
                }
                None => w != 0,
            };
            return TelemetrySample::new(
                tenant_id.clone(),
                point.tag_id.clone(),
                source_id.clone(),
                ingest_timestamp_ns,
                ingest_timestamp_ns,
                ClockOrigin::GatewayIngestFallback,
                DataQuality::Good,
                STATUS_OK,
                point.unit.clone(),
                TypedValue::Bool(b),
            )
            .map_err(ModbusMapError::Domain);
        }
        ModbusValueType::U16 => {
            let v = reorder_u16(raw_regs[0], point.byte_order);
            Some((TypedValue::I64(i64::from(v)), f64::from(v)))
        }
        ModbusValueType::I16 => {
            let v = reorder_u16(raw_regs[0], point.byte_order) as i16;
            Some((TypedValue::I64(i64::from(v)), f64::from(v)))
        }
        ModbusValueType::U32 => {
            let bytes = reorder_bytes_4([raw_regs[0], raw_regs[1]], point.byte_order);
            let v = u32::from_be_bytes(bytes);
            Some((TypedValue::I64(i64::from(v)), f64::from(v)))
        }
        ModbusValueType::I32 => {
            let bytes = reorder_bytes_4([raw_regs[0], raw_regs[1]], point.byte_order);
            let v = i32::from_be_bytes(bytes);
            Some((TypedValue::I64(i64::from(v)), f64::from(v)))
        }
        ModbusValueType::F32 => {
            let bytes = reorder_bytes_4([raw_regs[0], raw_regs[1]], point.byte_order);
            let v = f64::from(f32::from_be_bytes(bytes));
            if v.is_finite() {
                Some((TypedValue::F64(v), v))
            } else {
                None
            }
        }
        ModbusValueType::U64 => {
            let bytes = reorder_bytes_8(
                [raw_regs[0], raw_regs[1], raw_regs[2], raw_regs[3]],
                point.byte_order,
            );
            let v = u64::from_be_bytes(bytes);
            if point.scaling.is_some() {
                Some((TypedValue::F64(v as f64), v as f64))
            } else if let Ok(signed) = i64::try_from(v) {
                Some((TypedValue::I64(signed), v as f64))
            } else {
                return failure_sample(
                    point,
                    source_id,
                    tenant_id,
                    ingest_timestamp_ns,
                    DataQuality::BadType,
                    STATUS_BAD_TYPE,
                );
            }
        }
        ModbusValueType::I64 => {
            let bytes = reorder_bytes_8(
                [raw_regs[0], raw_regs[1], raw_regs[2], raw_regs[3]],
                point.byte_order,
            );
            let v = i64::from_be_bytes(bytes);
            Some((TypedValue::I64(v), v as f64))
        }
        ModbusValueType::F64 => {
            let bytes = reorder_bytes_8(
                [raw_regs[0], raw_regs[1], raw_regs[2], raw_regs[3]],
                point.byte_order,
            );
            let v = f64::from_be_bytes(bytes);
            if v.is_finite() {
                Some((TypedValue::F64(v), v))
            } else {
                None
            }
        }
    };

    let Some((base_value, as_f64)) = decoded else {
        return failure_sample(
            point,
            source_id,
            tenant_id,
            ingest_timestamp_ns,
            DataQuality::BadData,
            STATUS_BAD_DATA,
        );
    };

    let final_value = if let Some(sc) = point.scaling {
        let scaled = as_f64 * sc.scale + sc.offset;
        if !scaled.is_finite() {
            return failure_sample(
                point,
                source_id,
                tenant_id,
                ingest_timestamp_ns,
                DataQuality::BadData,
                STATUS_BAD_DATA,
            );
        }
        TypedValue::F64(scaled)
    } else {
        base_value
    };

    TelemetrySample::new(
        tenant_id.clone(),
        point.tag_id.clone(),
        source_id.clone(),
        ingest_timestamp_ns,
        ingest_timestamp_ns,
        ClockOrigin::GatewayIngestFallback,
        DataQuality::Good,
        STATUS_OK,
        point.unit.clone(),
        final_value,
    )
    .map_err(ModbusMapError::Domain)
}

/// Decodes raw coil / discrete-input bits into a domain `TelemetrySample`.
pub fn decode_bits_to_sample(
    point: &ValidatedModbusPoint,
    raw_bits: &[bool],
    source_id: &SourceId,
    tenant_id: &TenantId,
    ingest_timestamp_ns: i64,
) -> Result<TelemetrySample, ModbusMapError> {
    if !point.function.is_bit_area() || point.value_type != ModbusValueType::Bool {
        return failure_sample(
            point,
            source_id,
            tenant_id,
            ingest_timestamp_ns,
            DataQuality::BadConfig,
            STATUS_BAD_TYPE,
        );
    }
    if raw_bits.len() != 1 {
        return failure_sample(
            point,
            source_id,
            tenant_id,
            ingest_timestamp_ns,
            DataQuality::BadData,
            STATUS_BAD_DATA,
        );
    }

    TelemetrySample::new(
        tenant_id.clone(),
        point.tag_id.clone(),
        source_id.clone(),
        ingest_timestamp_ns,
        ingest_timestamp_ns,
        ClockOrigin::GatewayIngestFallback,
        DataQuality::Good,
        STATUS_OK,
        point.unit.clone(),
        TypedValue::Bool(raw_bits[0]),
    )
    .map_err(ModbusMapError::Domain)
}
