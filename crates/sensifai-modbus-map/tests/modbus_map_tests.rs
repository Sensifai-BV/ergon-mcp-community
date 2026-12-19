use std::path::PathBuf;

use sensifai_domain::{ClockOrigin, DataQuality, SourceId, TenantId, TypedValue};
use sensifai_modbus_map::{
    ModbusDeviceMap, ModbusMapError, ModbusReadFunction, ModbusValueType, WordByteOrder,
    decode_bits_to_sample, decode_registers_to_sample, plan_read_spans,
};

fn source() -> SourceId {
    SourceId::new("sil-modbus-1").unwrap()
}

fn tenant() -> TenantId {
    TenantId::new("tenant-a").unwrap()
}

#[test]
fn starter_yaml_maps_in_repo_load_and_validate_cleanly() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../connectors/modbus/maps");
    let entries: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("yaml"))
        .collect();
    assert_eq!(entries.len(), 5, "expected 5 curated starter YAML profiles");

    for path in entries {
        let map = ModbusDeviceMap::from_yaml_file(&path)
            .unwrap_or_else(|e| panic!("map {} failed validation: {e}", path.display()));
        assert!(!map.points().is_empty());
        assert_eq!(map.license, "Apache-2.0");
        for p in map.points() {
            assert!(matches!(
                p.function,
                ModbusReadFunction::Coils01
                    | ModbusReadFunction::DiscreteInputs02
                    | ModbusReadFunction::HoldingRegisters03
                    | ModbusReadFunction::InputRegisters04
            ));
        }
    }
}

#[test]
fn write_function_codes_and_invalid_schemas_fail_closed() {
    for bad_fn in ["fc05", "fc06", "fc15", "fc16", "write_single_register"] {
        let yaml = format!(
            r#"
schema_version: "sensifai.modbus.map.v1"
profile_id: "bad-write"
profile_origin: "adversarial"
license: "Apache-2.0"
default_unit_id: 1
points:
  - point_id: "p1"
    display_name: "Bad"
    function: "{bad_fn}"
    address: 0
    value_type: "u16"
"#
        );
        let err = ModbusDeviceMap::from_yaml_str(&yaml).expect_err("write FC must fail parse");
        assert!(matches!(err, ModbusMapError::YamlParse(_)));
    }

    let bad_unit = r#"
schema_version: "sensifai.modbus.map.v1"
profile_id: "bidi-tag"
profile_origin: "adversarial"
license: "Apache-2.0"
default_unit_id: 1
points:
  - point_id: "temp\u202E"
    display_name: "Alarm\u202Emsg"
    function: "holding_registers"
    address: 0
    value_type: "f32"
"#;
    assert!(ModbusDeviceMap::from_yaml_str(bad_unit).is_err());

    let overflow = r#"
schema_version: "sensifai.modbus.map.v1"
profile_id: "addr-overflow"
profile_origin: "adversarial"
license: "Apache-2.0"
default_unit_id: 1
points:
  - point_id: "over"
    display_name: "Overflow"
    function: "holding_registers"
    address: 65535
    value_type: "f32"
"#;
    assert!(ModbusDeviceMap::from_yaml_str(overflow).is_err());
}

#[test]
fn all_endiannesses_scaling_bits_and_non_finite_decode_fail_closed() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../connectors/modbus/maps/sil-reference-profile.yaml");
    let map = ModbusDeviceMap::from_yaml_file(&dir).unwrap();

    let [b0, b1, b2, b3] = 123.456_f32.to_be_bytes();
    let abcd = [u16::from_be_bytes([b0, b1]), u16::from_be_bytes([b2, b3])];
    let cdab = [u16::from_be_bytes([b2, b3]), u16::from_be_bytes([b0, b1])];
    let badc = [u16::from_be_bytes([b1, b0]), u16::from_be_bytes([b3, b2])];
    let dcba = [u16::from_be_bytes([b3, b2]), u16::from_be_bytes([b1, b0])];

    for (pid, regs) in [
        ("float_abcd_degC", abcd),
        ("float_cdab_degC", cdab),
        ("float_badc_degC", badc),
        ("float_dcba_degC", dcba),
    ] {
        let pt = map.get_point(pid).unwrap();
        let sample = decode_registers_to_sample(pt, &regs, &source(), &tenant(), 42).unwrap();
        assert_eq!(sample.quality, DataQuality::Good);
        assert_eq!(sample.clock_origin, ClockOrigin::GatewayIngestFallback);
        let val = sample.value.as_finite_f64().unwrap();
        assert!((val - f64::from(123.456_f32)).abs() < 1e-6);
    }

    // Truncated response -> BadData + Null (zero crash, zero silent numeric fallback)
    let pt_f32 = map.get_point("float_abcd_degC").unwrap();
    let bad_len = decode_registers_to_sample(pt_f32, &[0xDEAD], &source(), &tenant(), 43).unwrap();
    assert_eq!(bad_len.quality, DataQuality::BadData);
    assert_eq!(bad_len.value, TypedValue::Null);

    // IEEE-754 NaN -> BadData + Null
    let [n0, n1, n2, n3] = f32::NAN.to_be_bytes();
    let nan_regs = [u16::from_be_bytes([n0, n1]), u16::from_be_bytes([n2, n3])];
    let bad_nan = decode_registers_to_sample(pt_f32, &nan_regs, &source(), &tenant(), 44).unwrap();
    assert_eq!(bad_nan.quality, DataQuality::BadData);
    assert_eq!(bad_nan.value, TypedValue::Null);

    // Scaled u16 (2500 * 0.1 = 250.0)
    let pt_scaled = map.get_point("scaled_u16_degC").unwrap();
    let scaled = decode_registers_to_sample(pt_scaled, &[2500], &source(), &tenant(), 45).unwrap();
    assert_eq!(scaled.value, TypedValue::F64(250.0));

    // Coils & discrete inputs
    let pt_coil = map.get_point("coil_pump_run_0").unwrap();
    let coil = decode_bits_to_sample(pt_coil, &[true], &source(), &tenant(), 46).unwrap();
    assert_eq!(coil.quality, DataQuality::Good);
    assert_eq!(coil.value, TypedValue::Bool(true));

    // Bit extraction from register (generic VFD bit_offset=3)
    let vfd_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../connectors/modbus/maps/generic-vfd-drive.yaml");
    let vfd = ModbusDeviceMap::from_yaml_file(&vfd_path).unwrap();
    let fault = vfd.get_point("drive_fault_bit").unwrap();
    assert_eq!(fault.value_type, ModbusValueType::Bool);
    assert_eq!(fault.byte_order, WordByteOrder::Abcd);
    let bit_on = decode_registers_to_sample(fault, &[0b1000], &source(), &tenant(), 47).unwrap();
    assert_eq!(bit_on.value, TypedValue::Bool(true));
    let bit_off = decode_registers_to_sample(fault, &[0b0111], &source(), &tenant(), 48).unwrap();
    assert_eq!(bit_off.value, TypedValue::Bool(false));
}

#[test]
fn read_planner_coalesces_adjacent_spans_within_modbus_pdu_caps() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../connectors/modbus/maps/sil-reference-profile.yaml");
    let map = ModbusDeviceMap::from_yaml_file(&dir).unwrap();

    let plan = plan_read_spans(
        &map,
        &[
            "float_abcd_degC",
            "float_cdab_degC",
            "scaled_u16_degC",
            "input_reg_0",
            "coil_pump_run_0",
            "discrete_interlock_1",
        ],
        125,
        2_000,
        8,
    )
    .unwrap();

    assert_eq!(plan.requested_count, 6);
    // Holding regs 0..=12 (gap <= 8 between reg 4 and reg 12) coalesce into 1 PDU of 13 regs,
    // plus 1 input PDU, 1 coil PDU, 1 discrete input PDU = 4 PDUs instead of 6!
    assert_eq!(plan.pdus.len(), 4);
    assert_eq!(plan.pdus[0].function, ModbusReadFunction::Coils01);
    assert_eq!(plan.pdus[1].function, ModbusReadFunction::DiscreteInputs02);
    let holding = plan
        .pdus
        .iter()
        .find(|p| p.function == ModbusReadFunction::HoldingRegisters03)
        .unwrap();
    assert_eq!(holding.start_address, 0);
    assert_eq!(holding.count, 13);
    assert_eq!(holding.slices.len(), 3);
}

#[test]
fn modbus_map_parses_x_status_and_requires_attribution_for_cc_by() {
    use sensifai_modbus_map::MapTrustStatus;

    let sil_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../connectors/modbus/maps/sil-reference-profile.yaml");
    let sil = ModbusDeviceMap::from_yaml_file(&sil_path).unwrap();
    assert_eq!(sil.x_status, MapTrustStatus::SilFixture);

    let missing_attr = r#"
schema_version: "sensifai.modbus.map.v1"
profile_id: "cc-by-unattributed"
profile_origin: "third-party-community"
license: "CC-BY-4.0"
x_status: "community-unverified"
default_unit_id: 1
points:
  - point_id: "voltage_v"
    display_name: "Voltage"
    function: "input_registers"
    address: 0
    value_type: "u16"
"#;
    assert!(ModbusDeviceMap::from_yaml_str(missing_attr).is_err());

    let valid_cc_by = r#"
schema_version: "sensifai.modbus.map.v1"
profile_id: "cc-by-attributed"
profile_origin: "proxus-io/modbus-register-maps"
license: "CC-BY-4.0"
x_status: "bench-verified"
source_attribution: "Upstream Modbus register map adapted with CC-BY-4.0 attribution; see THIRD_PARTY_NOTICES.md"
notice_ref: "connectors/modbus/maps/THIRD_PARTY_NOTICES.md"
default_unit_id: 1
points:
  - point_id: "voltage_v"
    display_name: "Voltage"
    function: "input_registers"
    address: 0
    value_type: "u16"
"#;
    let map = ModbusDeviceMap::from_yaml_str(valid_cc_by).unwrap();
    assert_eq!(map.x_status, MapTrustStatus::BenchVerified);
    assert!(map.source_attribution.is_some());
}
