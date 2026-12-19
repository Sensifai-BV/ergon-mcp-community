use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::Path;

use sensifai_domain::{
    EngineeringUnit, TagId, UntrustedIndustrialText, validate_strict_identifier,
};
use serde::{Deserialize, Serialize};

use crate::ModbusMapError;

pub const MODBUS_MAP_SCHEMA_V1: &str = "sensifai.modbus.map.v1";
pub const MAX_POINTS_PER_MAP: usize = 1_000;

/// Structurally read-only Modbus function codes (`0x01..=0x04`).
///
/// Write/control function codes (`0x05`, `0x06`, `0x0F`, `0x10`, `0x16`, `0x17`) cannot
/// be represented in this type and fail deserialization immediately.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModbusReadFunction {
    #[serde(alias = "coils", alias = "fc01", alias = "0x01")]
    Coils01,
    #[serde(alias = "discrete_inputs", alias = "fc02", alias = "0x02")]
    DiscreteInputs02,
    #[serde(alias = "holding_registers", alias = "fc03", alias = "0x03")]
    HoldingRegisters03,
    #[serde(alias = "input_registers", alias = "fc04", alias = "0x04")]
    InputRegisters04,
}

impl ModbusReadFunction {
    pub fn is_bit_area(self) -> bool {
        matches!(self, Self::Coils01 | Self::DiscreteInputs02)
    }

    pub fn function_code(self) -> u8 {
        match self {
            Self::Coils01 => 0x01,
            Self::DiscreteInputs02 => 0x02,
            Self::HoldingRegisters03 => 0x03,
            Self::InputRegisters04 => 0x04,
        }
    }
}

/// Documented Modbus register word/byte orderings across multi-byte numeric types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum WordByteOrder {
    /// Big-endian word + big-endian byte within word `[b0, b1, b2, b3]`.
    #[default]
    #[serde(alias = "ABCD", alias = "abcd", alias = "big_endian")]
    Abcd,
    /// Full little-endian `[b3, b2, b1, b0]`.
    #[serde(alias = "DCBA", alias = "dcba", alias = "little_endian")]
    Dcba,
    /// Big-endian words with swapped bytes within each 16-bit word `[b1, b0, b3, b2]`.
    #[serde(alias = "BADC", alias = "badc", alias = "byte_swap")]
    Badc,
    /// Word-swapped little-endian words with big-endian bytes `[b2, b3, b0, b1]`.
    #[serde(alias = "CDAB", alias = "cdab", alias = "word_swap")]
    Cdab,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModbusValueType {
    Bool,
    U16,
    I16,
    U32,
    I32,
    F32,
    U64,
    I64,
    F64,
}

impl ModbusValueType {
    /// Number of 16-bit registers (for `HoldingRegisters03`/`InputRegisters04`) or 1-bit slots
    /// (for `Coils01`/`DiscreteInputs02` when `Bool`) consumed by this type.
    pub fn slot_count(self) -> u16 {
        match self {
            Self::Bool | Self::U16 | Self::I16 => 1,
            Self::U32 | Self::I32 | Self::F32 => 2,
            Self::U64 | Self::I64 | Self::F64 => 4,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct RegisterScaling {
    pub scale: f64,
    #[serde(default)]
    pub offset: f64,
}

/// Provenance and field-validation trust tier for Modbus device maps (`x_status`),
/// separating calibrated lab fixtures from vendor manuals and community-contributed profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum MapTrustStatus {
    #[default]
    Unspecified,
    #[serde(alias = "bench_verified")]
    BenchVerified,
    #[serde(alias = "vendor_doc")]
    VendorDoc,
    #[serde(alias = "community_unverified")]
    CommunityUnverified,
    #[serde(alias = "sil_fixture")]
    SilFixture,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawModbusMapFile {
    schema_version: String,
    profile_id: String,
    profile_origin: String,
    license: String,
    #[serde(default)]
    x_status: MapTrustStatus,
    #[serde(default)]
    source_attribution: Option<String>,
    #[serde(default)]
    notice_ref: Option<String>,
    default_unit_id: u8,
    #[serde(default)]
    default_byte_order: WordByteOrder,
    points: Vec<RawModbusPointDef>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawModbusPointDef {
    point_id: String,
    display_name: String,
    function: ModbusReadFunction,
    address: u16,
    #[serde(default)]
    bit_offset: Option<u8>,
    value_type: ModbusValueType,
    #[serde(default)]
    byte_order: Option<WordByteOrder>,
    #[serde(default)]
    unit: Option<String>,
    #[serde(default)]
    scaling: Option<RegisterScaling>,
    #[serde(default)]
    description: Option<String>,
}

/// Validated, immutable read-only Modbus point definition with sanitized metadata.
#[derive(Debug, Clone, PartialEq)]
pub struct ValidatedModbusPoint {
    pub tag_id: TagId,
    pub display_name: UntrustedIndustrialText,
    pub function: ModbusReadFunction,
    pub address: u16,
    pub bit_offset: Option<u8>,
    pub value_type: ModbusValueType,
    pub byte_order: WordByteOrder,
    pub unit: Option<EngineeringUnit>,
    pub scaling: Option<RegisterScaling>,
    pub description: Option<UntrustedIndustrialText>,
}

impl ValidatedModbusPoint {
    pub fn slot_count(&self) -> u16 {
        self.value_type.slot_count()
    }
}

/// Loaded and statically verified Modbus YAML device profile.
#[derive(Debug, Clone, PartialEq)]
pub struct ModbusDeviceMap {
    pub schema_version: String,
    pub profile_id: String,
    pub profile_origin: String,
    pub license: String,
    pub x_status: MapTrustStatus,
    pub source_attribution: Option<String>,
    pub notice_ref: Option<String>,
    pub default_unit_id: u8,
    pub default_byte_order: WordByteOrder,
    points: Vec<ValidatedModbusPoint>,
    index_by_id: BTreeMap<String, usize>,
}

impl ModbusDeviceMap {
    pub fn from_yaml_file(path: &Path) -> Result<Self, ModbusMapError> {
        let content = fs::read_to_string(path).map_err(|e| ModbusMapError::Io {
            path: path.display().to_string(),
            detail: e.to_string(),
        })?;
        Self::from_yaml_str(&content)
    }

    pub fn from_yaml_str(raw: &str) -> Result<Self, ModbusMapError> {
        let parsed: RawModbusMapFile = yaml_serde::from_str(raw)?;
        if parsed.schema_version != MODBUS_MAP_SCHEMA_V1 {
            return Err(ModbusMapError::SchemaValidation(format!(
                "unsupported schema_version `{}`; expected `{}`",
                parsed.schema_version, MODBUS_MAP_SCHEMA_V1
            )));
        }

        let profile_id = validate_strict_identifier("profile_id", &parsed.profile_id, 96)?;
        if parsed.profile_origin.trim().is_empty() {
            return Err(ModbusMapError::SchemaValidation(
                "profile_origin cannot be empty".into(),
            ));
        }
        if parsed.license.trim().is_empty() {
            return Err(ModbusMapError::SchemaValidation(
                "license cannot be empty".into(),
            ));
        }
        let license_norm = parsed.license.trim().to_ascii_uppercase();
        let source_attribution = parsed
            .source_attribution
            .as_deref()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if license_norm.contains("CC-BY") && source_attribution.is_none() {
            return Err(ModbusMapError::SchemaValidation(
                "CC-BY* Modbus map requires non-empty `source_attribution` provenance".into(),
            ));
        }
        let notice_ref = parsed
            .notice_ref
            .as_deref()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if parsed.default_unit_id == 0 || parsed.default_unit_id > 247 {
            return Err(ModbusMapError::SchemaValidation(format!(
                "default_unit_id {} outside Modbus unit range 1..=247",
                parsed.default_unit_id
            )));
        }
        if parsed.points.is_empty() || parsed.points.len() > MAX_POINTS_PER_MAP {
            return Err(ModbusMapError::SchemaValidation(format!(
                "points count {} outside 1..={}",
                parsed.points.len(),
                MAX_POINTS_PER_MAP
            )));
        }

        let mut seen = HashSet::new();
        let mut points = Vec::with_capacity(parsed.points.len());
        let mut index_by_id = BTreeMap::new();

        for p in parsed.points {
            let tag_id = TagId::new(&p.point_id)?;
            if !seen.insert(tag_id.as_str().to_string()) {
                return Err(ModbusMapError::SchemaValidation(format!(
                    "duplicate point_id `{}`",
                    tag_id.as_str()
                )));
            }

            if p.function.is_bit_area() {
                if p.value_type != ModbusValueType::Bool {
                    return Err(ModbusMapError::SchemaValidation(format!(
                        "point `{}` in coil/discrete area must use value_type `bool`",
                        tag_id.as_str()
                    )));
                }
                if p.bit_offset.is_some() {
                    return Err(ModbusMapError::SchemaValidation(format!(
                        "point `{}` in coil/discrete area cannot define bit_offset",
                        tag_id.as_str()
                    )));
                }
                if p.scaling.is_some() {
                    return Err(ModbusMapError::SchemaValidation(format!(
                        "point `{}` bool cannot define numeric scaling",
                        tag_id.as_str()
                    )));
                }
            } else if let Some(bit) = p.bit_offset
                && (p.value_type != ModbusValueType::Bool || bit > 15)
            {
                return Err(ModbusMapError::SchemaValidation(format!(
                    "point `{}` bit_offset ({bit}) requires value_type `bool` and bit 0..=15",
                    tag_id.as_str()
                )));
            }

            if let Some(sc) = p.scaling {
                if p.value_type == ModbusValueType::Bool {
                    return Err(ModbusMapError::SchemaValidation(format!(
                        "point `{}` bool cannot define scaling",
                        tag_id.as_str()
                    )));
                }
                if !sc.scale.is_finite() || sc.scale == 0.0 || !sc.offset.is_finite() {
                    return Err(ModbusMapError::SchemaValidation(format!(
                        "point `{}` scaling requires finite non-zero scale and finite offset",
                        tag_id.as_str()
                    )));
                }
            }

            let count = p.value_type.slot_count();
            if p.address.checked_add(count - 1).is_none() {
                return Err(ModbusMapError::SchemaValidation(format!(
                    "point `{}` address {} + span {} overflows u16 address space",
                    tag_id.as_str(),
                    p.address,
                    count
                )));
            }

            let unit = match p.unit {
                Some(u) if !u.trim().is_empty() => Some(EngineeringUnit::new(u)?),
                Some(_) => {
                    return Err(ModbusMapError::SchemaValidation(format!(
                        "point `{}` empty unit string; omit `unit` for unitless signals",
                        tag_id.as_str()
                    )));
                }
                None => None,
            };

            let display_name = UntrustedIndustrialText::from_raw(&p.display_name);
            let description = p
                .description
                .as_deref()
                .map(UntrustedIndustrialText::from_raw);

            let idx = points.len();
            index_by_id.insert(tag_id.as_str().to_string(), idx);
            points.push(ValidatedModbusPoint {
                tag_id,
                display_name,
                function: p.function,
                address: p.address,
                bit_offset: p.bit_offset,
                value_type: p.value_type,
                byte_order: p.byte_order.unwrap_or(parsed.default_byte_order),
                unit,
                scaling: p.scaling,
                description,
            });
        }

        Ok(Self {
            schema_version: parsed.schema_version,
            profile_id,
            profile_origin: parsed.profile_origin.trim().to_string(),
            license: parsed.license.trim().to_string(),
            x_status: parsed.x_status,
            source_attribution,
            notice_ref,
            default_unit_id: parsed.default_unit_id,
            default_byte_order: parsed.default_byte_order,
            points,
            index_by_id,
        })
    }

    pub fn points(&self) -> &[ValidatedModbusPoint] {
        &self.points
    }

    pub fn get_point(&self, point_id: &str) -> Option<&ValidatedModbusPoint> {
        self.index_by_id
            .get(point_id)
            .and_then(|idx| self.points.get(*idx))
    }

    pub fn index_of(&self, point_id: &str) -> Option<usize> {
        self.index_by_id.get(point_id).copied()
    }
}
