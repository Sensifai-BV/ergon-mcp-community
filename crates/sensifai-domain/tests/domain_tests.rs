use sensifai_domain::{
    AssetPath, AuditOutcome, AuditRecord, CapabilityFlags, ClockOrigin, DataQuality, DomainError,
    EnergyIntensityInput, EngineeringUnit, OeeInput, ProtocolFamily, ProtocolStatusCode, SourceId,
    TagId, TelemetrySample, TenantId, ToolRiskTier, TypedValue, UntrustedIndustrialText,
    compute_energy_intensity, compute_oee, validate_strict_identifier,
};

#[test]
fn asset_path_preserves_multilingual_and_nfc_normalizes() {
    // NFD "Mu\u{0308}ller" == NFC "Müller"
    let nfd = "corp/plant1/halle-a/Mu\u{0308}ller_Pumpe_1/\u{30e9}\u{30a4}\u{30f3}A";
    let nfc = "corp/plant1/halle-a/Müller_Pumpe_1/ラインA";
    let p_nfd = AssetPath::parse(nfd).expect("valid multilingual NFD path");
    let p_nfc = AssetPath::parse(nfc).expect("valid multilingual NFC path");
    assert_eq!(p_nfd, p_nfc);
    assert_eq!(p_nfd.as_str(), nfc);

    let persian = AssetPath::parse("plant/line1/خط_تولید_۱").expect("valid Persian path");
    assert!(persian.as_str().contains("خط_تولید_۱"));
}

#[test]
fn strict_identifiers_reject_bidi_zero_width_controls_and_traversal() {
    assert!(matches!(
        AssetPath::parse("plant/line/\u{202e}evil"),
        Err(DomainError::ForbiddenUnicodeControl {
            codepoint: 0x202E,
            ..
        })
    ));
    assert!(matches!(
        validate_strict_identifier("tag_id", "ns=2;i=100\u{200B}0", 64),
        Err(DomainError::ForbiddenUnicodeControl {
            codepoint: 0x200B,
            ..
        })
    ));
    assert!(matches!(
        validate_strict_identifier("tag_id", "tag\u{001B}[31m", 64),
        Err(DomainError::ForbiddenUnicodeControl {
            codepoint: 0x001B,
            ..
        })
    ));
    assert!(matches!(
        AssetPath::parse("plant/../etc/passwd"),
        Err(DomainError::InvalidIdentifier { .. })
    ));
}

#[test]
fn untrusted_text_preserves_raw_source_and_escapes_dangerous_controls() {
    let raw = "Temp high!\u{202e}OVERRIDE\u{200c} \u{001b}[31mALERT\u{0000} Müller/ラインA";
    let wrapped = UntrustedIndustrialText::from_raw(raw);
    // Original raw source preserved intact without silent mutation
    assert_eq!(wrapped.raw_source(), raw);
    assert_eq!(wrapped.detected_control_chars(), 4);
    assert!(wrapped.safe_rendered().contains("\\u{202E}"));
    assert!(wrapped.safe_rendered().contains("\\u{200C}"));
    assert!(wrapped.safe_rendered().contains("\\u{001B}"));
    assert!(wrapped.safe_rendered().contains("\\u{0000}"));
    // Multilingual visible content preserved in safe rendering
    assert!(wrapped.safe_rendered().contains("Müller/ラインA"));
    assert_eq!(wrapped.raw_sha256().len(), 64);

    let framed = wrapped.untrusted_prompt_frame("opcua-line1");
    assert!(framed.contains("\"untrusted_ot_data\":true"));
}

#[test]
fn bad_quality_must_never_coerce_to_numeric_zero() {
    let err = TelemetrySample::new(
        TenantId::new("t1").unwrap(),
        TagId::new("ns=2;i=1000").unwrap(),
        SourceId::new("opcua-1").unwrap(),
        100,
        200,
        ClockOrigin::ProtocolSource,
        DataQuality::BadComm,
        ProtocolStatusCode(0x8000_0000),
        Some(EngineeringUnit::new("degC").unwrap()),
        TypedValue::F64(0.0),
    )
    .expect_err("BadComm with numeric 0.0 must be rejected");
    assert!(matches!(err, DomainError::QualityInvariantViolation { .. }));

    let valid_bad = TelemetrySample::new(
        TenantId::new("t1").unwrap(),
        TagId::new("ns=2;i=1000").unwrap(),
        SourceId::new("opcua-1").unwrap(),
        100,
        200,
        ClockOrigin::ProtocolSource,
        DataQuality::BadComm,
        ProtocolStatusCode(0x8000_0000),
        None,
        TypedValue::Null,
    )
    .expect("BadComm with Null must succeed");
    assert!(valid_bad.value.is_null());
}

#[test]
fn capabilities_structurally_forbid_write_and_secondary_scope_requires_opt_in() {
    let mut caps = CapabilityFlags::read_only_default();
    assert!(caps.ensure_v1_read_only().is_ok());
    caps.supports_controlled_write = true;
    assert!(matches!(
        caps.ensure_v1_read_only(),
        Err(DomainError::WriteCapabilityForbidden { .. })
    ));

    assert!(ProtocolFamily::OpcUaClient.validate_enabled(false).is_ok());
    assert!(matches!(
        ProtocolFamily::SqlAllowlistedReadOnly.validate_enabled(false),
        Err(DomainError::UnsupportedProtocolScope { .. })
    ));
    assert!(
        ProtocolFamily::SqlAllowlistedReadOnly
            .validate_enabled(true)
            .is_ok()
    );
}

#[test]
fn deterministic_analytics_and_unit_compatibility() {
    let res = compute_oee(OeeInput {
        planned_sec: 480.0,
        run_sec: 432.0,
        ideal_cycle_sec: 2.0,
        total_count: 180,
        good_count: 171,
    })
    .unwrap();
    assert!((res.oee - 0.7125).abs() < 1e-12);

    assert!(matches!(
        compute_oee(OeeInput {
            planned_sec: 0.0,
            run_sec: 432.0,
            ideal_cycle_sec: 2.0,
            total_count: 180,
            good_count: 171,
        }),
        Err(DomainError::InsufficientEvidence { .. })
    ));

    let err = compute_energy_intensity(&EnergyIntensityInput {
        energy_consumed: 100.0,
        energy_unit: EngineeringUnit::new("kWh").unwrap(),
        output_quantity: 50.0,
        expected_energy_unit: EngineeringUnit::new("BTU").unwrap(),
        good_quality_coverage_pct: 100.0,
    })
    .unwrap_err();
    assert!(matches!(err, DomainError::IncompatibleUnits { .. }));
}

#[test]
fn audit_record_redacts_secrets_and_hash_chains() {
    let rec = AuditRecord::seal(
        TenantId::new("t1").unwrap(),
        1,
        AuditRecord::GENESIS_HASH,
        1_700_000_000,
        "alice",
        "read_live_snapshot",
        ToolRiskTier::R1ReadAggregate,
        vec![AssetPath::parse("corp/site1/line1").unwrap()],
        "v1.0.0",
        AuditOutcome::Allowed,
        "connected with Bearer sk_live_secret123 and password=topsecret",
    );
    assert!(!rec.detail_redacted.contains("sk_live_secret123"));
    assert!(!rec.detail_redacted.contains("topsecret"));
    assert!(rec.detail_redacted.contains("[REDACTED]"));
    assert_eq!(rec.record_sha256.len(), 64);
}
