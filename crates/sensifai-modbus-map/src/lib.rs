#![forbid(unsafe_code)]
//! Declarative read-only Modbus YAML register map schema, static validator,
//! deterministic endian decoder (`ABCD`/`DCBA`/`BADC`/`CDAB`), and bounded read planner.
//!
//! Write function codes (`0x05`, `0x06`, `0x0F`, `0x10`, `0x16`, `0x17`) are structurally
//! unrepresentable in `ModbusReadFunction`.

pub mod decoder;
pub mod error;
pub mod planner;
pub mod schema;

pub use decoder::{
    decode_bits_to_sample, decode_registers_to_sample, failure_sample, reorder_bytes_4,
    reorder_bytes_8,
};
pub use error::ModbusMapError;
pub use planner::{PlannedPduRead, PlannedPointSlice, ReadBatchPlan, plan_read_spans};
pub use schema::{
    MODBUS_MAP_SCHEMA_V1, MapTrustStatus, ModbusDeviceMap, ModbusReadFunction, ModbusValueType,
    RegisterScaling, ValidatedModbusPoint, WordByteOrder,
};
