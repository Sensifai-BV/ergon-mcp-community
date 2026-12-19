#![forbid(unsafe_code)]
//! Clean-room deterministic Sparkplug B v3.0 (ISO/IEC 20237) passive consumer state machine
//! plus bounded read-only MQTT 3.1.1 / 5.0 scalar/JSON topic telemetry mapping.
//!
//! Strictly passive: never publishes `NCMD`, `DCMD`, `STATE`, or any broker message.

use std::collections::{BTreeMap, HashMap};

use prost::Message;
use sensifai_domain::{
    ClockOrigin, DataQuality, EngineeringUnit, ProtocolStatusCode, SourceId, TagId,
    TelemetrySample, TenantId, TypedValue, UntrustedIndustrialText,
};

use crate::sparkplug_pb;

pub const SPARKPLUG_PREFIX: &str = "spBv1.0";
pub const MAX_TOPIC_BYTES: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SparkplugMessageKind {
    Nbirth,
    Ndeath,
    Dbirth,
    Ddeath,
    Ndata,
    Ddata,
    IgnoredCommandOrState(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SparkplugTopic {
    pub group_id: String,
    pub message_kind: SparkplugMessageKind,
    pub edge_node_id: String,
    pub device_id: Option<String>,
}

/// Parses `spBv1.0/<group_id>/<MESSAGE_TYPE>/<edge_node_id>[/<device_id>]`.
pub fn parse_sparkplug_topic(topic: &str) -> Option<SparkplugTopic> {
    if topic.is_empty() || topic.len() > MAX_TOPIC_BYTES {
        return None;
    }
    let parts: Vec<&str> = topic.split('/').collect();
    if parts.first() != Some(&SPARKPLUG_PREFIX) || parts.len() < 4 || parts.len() > 5 {
        return None;
    }
    let group_id = UntrustedIndustrialText::from_raw(parts[1])
        .safe_rendered()
        .to_string();
    let edge_node_id = UntrustedIndustrialText::from_raw(parts[3])
        .safe_rendered()
        .to_string();
    let device_id = parts.get(4).map(|d| {
        UntrustedIndustrialText::from_raw(*d)
            .safe_rendered()
            .to_string()
    });
    if group_id.is_empty() || edge_node_id.is_empty() {
        return None;
    }

    let message_kind = match parts[2] {
        "NBIRTH" => SparkplugMessageKind::Nbirth,
        "NDEATH" => SparkplugMessageKind::Ndeath,
        "DBIRTH" => SparkplugMessageKind::Dbirth,
        "DDEATH" => SparkplugMessageKind::Ddeath,
        "NDATA" => SparkplugMessageKind::Ndata,
        "DDATA" => SparkplugMessageKind::Ddata,
        other => SparkplugMessageKind::IgnoredCommandOrState(other.to_string()),
    };

    Some(SparkplugTopic {
        group_id,
        message_kind,
        edge_node_id,
        device_id,
    })
}

#[derive(Debug, Clone)]
struct AliasBinding {
    metric_name: String,
    datatype: u32,
    unit: Option<EngineeringUnit>,
}

#[derive(Debug, Clone, Default)]
pub struct EdgeNodeLifecycle {
    pub online: bool,
    pub active_bd_seq: Option<u64>,
    pub expected_seq: Option<u8>,
    pub out_of_sync: bool,
    pub last_sync_detail: Option<String>,
    pub seq_gap_count: u64,
    pub stale_ndeath_ignored_count: u64,
    pub unknown_alias_count: u64,
    pub device_online: BTreeMap<String, bool>,
    aliases: HashMap<(Option<String>, u64), AliasBinding>,
}

#[derive(Debug, Clone)]
pub struct TrackedMqttPoint {
    pub point_id: String,
    pub display_name: UntrustedIndustrialText,
    pub data_type_label: String,
    pub group_id: Option<String>,
    pub edge_node_id: Option<String>,
    pub device_id: Option<String>,
    pub sample: TelemetrySample,
}

#[derive(Debug, Clone, Default)]
pub struct IngestReport {
    pub updated_point_ids: Vec<String>,
    pub ignored_command_topic: bool,
    pub stale_ndeath_ignored: bool,
    pub seq_out_of_sync: bool,
    pub unknown_aliases_skipped: usize,
}

/// Deterministic Sparkplug B v3.0 + MQTT telemetry state store.
pub struct PassiveMqttStore {
    tenant_id: TenantId,
    source_id: SourceId,
    max_tracked_metrics: usize,
    nodes: BTreeMap<(String, String), EdgeNodeLifecycle>,
    points: BTreeMap<String, TrackedMqttPoint>,
    pub dropped_over_capacity_count: u64,
    pub malformed_payload_count: u64,
    pub ignored_command_messages: u64,
}

impl PassiveMqttStore {
    pub fn new(tenant_id: TenantId, source_id: SourceId, max_tracked_metrics: usize) -> Self {
        Self {
            tenant_id,
            source_id,
            max_tracked_metrics: max_tracked_metrics.max(1),
            nodes: BTreeMap::new(),
            points: BTreeMap::new(),
            dropped_over_capacity_count: 0,
            malformed_payload_count: 0,
            ignored_command_messages: 0,
        }
    }

    pub fn points(&self) -> &BTreeMap<String, TrackedMqttPoint> {
        &self.points
    }

    pub fn nodes(&self) -> &BTreeMap<(String, String), EdgeNodeLifecycle> {
        &self.nodes
    }

    pub fn any_out_of_sync(&self) -> bool {
        self.nodes.values().any(|n| n.out_of_sync)
    }

    pub fn total_seq_gaps(&self) -> u64 {
        self.nodes.values().map(|n| n.seq_gap_count).sum()
    }

    pub fn total_stale_ndeaths_ignored(&self) -> u64 {
        self.nodes
            .values()
            .map(|n| n.stale_ndeath_ignored_count)
            .sum()
    }

    /// Dispatches an arriving MQTT publish payload into Sparkplug or raw read-only telemetry.
    pub fn ingest_message(
        &mut self,
        topic: &str,
        payload: &[u8],
        ingest_ns: i64,
        sparkplug_mode: bool,
    ) -> IngestReport {
        if topic.starts_with(SPARKPLUG_PREFIX) || sparkplug_mode {
            if let Some(parsed) = parse_sparkplug_topic(topic) {
                return self.ingest_sparkplug(parsed, payload, ingest_ns);
            }
            if sparkplug_mode && topic.starts_with("STATE/") {
                self.ignored_command_messages += 1;
                return IngestReport {
                    ignored_command_topic: true,
                    ..Default::default()
                };
            }
        }
        self.ingest_raw_topic_message(topic, payload, ingest_ns)
    }

    fn ingest_sparkplug(
        &mut self,
        topic: SparkplugTopic,
        payload_bytes: &[u8],
        ingest_ns: i64,
    ) -> IngestReport {
        if let SparkplugMessageKind::IgnoredCommandOrState(_) = topic.message_kind {
            self.ignored_command_messages += 1;
            return IngestReport {
                ignored_command_topic: true,
                ..Default::default()
            };
        }

        let Ok(payload) = sparkplug_pb::Payload::decode(payload_bytes) else {
            self.malformed_payload_count += 1;
            return IngestReport::default();
        };

        let node_key = (topic.group_id.clone(), topic.edge_node_id.clone());
        let mut report = IngestReport::default();

        match topic.message_kind {
            SparkplugMessageKind::Nbirth => {
                let bd_seq = extract_bd_seq(&payload.metrics);
                let seq_u8 = payload.seq.map(|s| (s & 0xff) as u8);
                let node = self.nodes.entry(node_key.clone()).or_default();
                node.aliases.clear();
                node.device_online.clear();
                node.online = true;
                node.active_bd_seq = bd_seq;
                if seq_u8 == Some(0) {
                    node.out_of_sync = false;
                    node.last_sync_detail = None;
                    node.expected_seq = Some(1);
                } else {
                    node.out_of_sync = true;
                    node.seq_gap_count += 1;
                    node.last_sync_detail = Some(format!(
                        "NBIRTH expected seq=0, got {:?}; passive mode omits NCMD",
                        payload.seq
                    ));
                    node.expected_seq = seq_u8.map(|s| s.wrapping_add(1));
                    report.seq_out_of_sync = true;
                }
                self.apply_birth_or_data_metrics(
                    &topic,
                    None,
                    &payload,
                    ingest_ns,
                    true,
                    &mut report,
                );
            }
            SparkplugMessageKind::Dbirth => {
                let dev = topic.device_id.clone();
                let seq_u8 = payload.seq.map(|s| (s & 0xff) as u8);
                let node = self.nodes.entry(node_key.clone()).or_default();
                if let Some(ref dev_id) = dev {
                    node.aliases.retain(|(d, _), _| d.as_ref() != Some(dev_id));
                    node.device_online.insert(dev_id.clone(), true);
                }
                Self::check_sequence(node, seq_u8, "DBIRTH", &mut report);
                self.apply_birth_or_data_metrics(
                    &topic,
                    dev.as_deref(),
                    &payload,
                    ingest_ns,
                    true,
                    &mut report,
                );
            }
            SparkplugMessageKind::Ndata | SparkplugMessageKind::Ddata => {
                let is_device = matches!(topic.message_kind, SparkplugMessageKind::Ddata);
                let dev = if is_device {
                    topic.device_id.clone()
                } else {
                    None
                };
                let seq_u8 = payload.seq.map(|s| (s & 0xff) as u8);
                let node = self.nodes.entry(node_key.clone()).or_default();
                if !node.online {
                    node.out_of_sync = true;
                    node.last_sync_detail = Some(
                        "received Sparkplug DATA while edge node offline/unborn; awaiting natural NBIRTH"
                            .into(),
                    );
                    report.seq_out_of_sync = true;
                }
                Self::check_sequence(
                    node,
                    seq_u8,
                    if is_device { "DDATA" } else { "NDATA" },
                    &mut report,
                );
                self.apply_birth_or_data_metrics(
                    &topic,
                    dev.as_deref(),
                    &payload,
                    ingest_ns,
                    false,
                    &mut report,
                );
            }
            SparkplugMessageKind::Ndeath => {
                let death_bd_seq = extract_bd_seq(&payload.metrics);
                let node = self.nodes.entry(node_key.clone()).or_default();
                let stale = match (node.active_bd_seq, death_bd_seq) {
                    (Some(active), Some(dead)) if active != dead => true,
                    (Some(_), None) => true,
                    _ => false,
                };
                if stale {
                    node.stale_ndeath_ignored_count += 1;
                    report.stale_ndeath_ignored = true;
                    return report;
                }
                node.online = false;
                node.expected_seq = None;
                for v in node.device_online.values_mut() {
                    *v = false;
                }
                self.mark_scope_stale(
                    &topic.group_id,
                    &topic.edge_node_id,
                    None,
                    ingest_ns,
                    "edge node NDEATH received",
                    &mut report,
                );
            }
            SparkplugMessageKind::Ddeath => {
                if let Some(dev_id) = topic.device_id.as_deref() {
                    if let Some(node) = self.nodes.get_mut(&node_key) {
                        node.device_online.insert(dev_id.to_string(), false);
                    }
                    self.mark_scope_stale(
                        &topic.group_id,
                        &topic.edge_node_id,
                        Some(dev_id),
                        ingest_ns,
                        "device DDEATH received",
                        &mut report,
                    );
                }
            }
            SparkplugMessageKind::IgnoredCommandOrState(_) => unreachable!(),
        }

        report
    }

    fn check_sequence(
        node: &mut EdgeNodeLifecycle,
        seq: Option<u8>,
        kind: &str,
        report: &mut IngestReport,
    ) {
        match (node.expected_seq, seq) {
            (Some(exp), Some(got)) if exp == got => {
                node.expected_seq = Some(got.wrapping_add(1));
            }
            (Some(exp), Some(got)) => {
                node.out_of_sync = true;
                node.seq_gap_count += 1;
                node.last_sync_detail = Some(format!(
                    "Sparkplug {kind} seq gap: expected {exp}, got {got}; passive consumer omits NCMD Rebirth"
                ));
                node.expected_seq = Some(got.wrapping_add(1));
                report.seq_out_of_sync = true;
            }
            (None, Some(got)) => {
                node.out_of_sync = true;
                node.seq_gap_count += 1;
                node.last_sync_detail = Some(format!(
                    "Sparkplug {kind} seq={got} arrived before NBIRTH; passive consumer omits NCMD Rebirth"
                ));
                node.expected_seq = Some(got.wrapping_add(1));
                report.seq_out_of_sync = true;
            }
            (_, None) => {
                node.out_of_sync = true;
                node.seq_gap_count += 1;
                node.last_sync_detail = Some(format!("Sparkplug {kind} missing seq field"));
                report.seq_out_of_sync = true;
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_birth_or_data_metrics(
        &mut self,
        topic: &SparkplugTopic,
        dev_id: Option<&str>,
        payload: &sparkplug_pb::Payload,
        ingest_ns: i64,
        is_birth: bool,
        report: &mut IngestReport,
    ) {
        let node_key = (topic.group_id.clone(), topic.edge_node_id.clone());
        let dev_opt = dev_id.map(str::to_string);
        let payload_ts_ms = payload.timestamp;

        for m in &payload.metrics {
            let safe_name_from_msg = m
                .name
                .as_deref()
                .map(|n| {
                    UntrustedIndustrialText::from_raw(n)
                        .safe_rendered()
                        .to_string()
                })
                .filter(|n| !n.is_empty());

            let prop_unit = extract_eng_unit(m.properties.as_ref());

            if is_birth
                && let (Some(alias), Some(name)) = (m.alias, safe_name_from_msg.clone())
                && let Some(node) = self.nodes.get_mut(&node_key)
            {
                node.aliases.insert(
                    (dev_opt.clone(), alias),
                    AliasBinding {
                        metric_name: name,
                        datatype: m.datatype.unwrap_or(0),
                        unit: prop_unit.clone(),
                    },
                );
            }

            let resolved = match (safe_name_from_msg, m.alias) {
                (Some(n), _) => Some((n, m.datatype.unwrap_or(0), prop_unit)),
                (None, Some(alias)) => self
                    .nodes
                    .get(&node_key)
                    .and_then(|n| n.aliases.get(&(dev_opt.clone(), alias)))
                    .map(|b| {
                        (
                            b.metric_name.clone(),
                            m.datatype.unwrap_or(b.datatype),
                            prop_unit.or_else(|| b.unit.clone()),
                        )
                    }),
                (None, None) => None,
            };

            let Some((metric_name, datatype, unit)) = resolved else {
                if let Some(node) = self.nodes.get_mut(&node_key) {
                    node.unknown_alias_count += 1;
                }
                report.unknown_aliases_skipped += 1;
                continue;
            };

            let point_id =
                make_sparkplug_point_id(&topic.group_id, &topic.edge_node_id, dev_id, &metric_name);
            if !self.points.contains_key(&point_id) && self.points.len() >= self.max_tracked_metrics
            {
                self.dropped_over_capacity_count += 1;
                continue;
            }

            let Ok(tag_id) = TagId::new(&point_id) else {
                continue;
            };

            let (src_ts_ns, clock_origin) = match m.timestamp.or(payload_ts_ms) {
                Some(ms) => (
                    (ms as i128).saturating_mul(1_000_000) as i64,
                    ClockOrigin::ProtocolSource,
                ),
                None => (ingest_ns, ClockOrigin::GatewayIngestFallback),
            };

            let (quality, value, type_label) = decode_metric_value(m, datatype);
            let Ok(sample) = TelemetrySample::new(
                self.tenant_id.clone(),
                tag_id,
                self.source_id.clone(),
                src_ts_ns,
                ingest_ns,
                clock_origin,
                quality,
                ProtocolStatusCode(0),
                unit,
                value,
            ) else {
                continue;
            };

            self.points.insert(
                point_id.clone(),
                TrackedMqttPoint {
                    point_id: point_id.clone(),
                    display_name: UntrustedIndustrialText::from_raw(&metric_name),
                    data_type_label: type_label,
                    group_id: Some(topic.group_id.clone()),
                    edge_node_id: Some(topic.edge_node_id.clone()),
                    device_id: dev_opt.clone(),
                    sample,
                },
            );
            report.updated_point_ids.push(point_id);
        }
    }

    fn mark_scope_stale(
        &mut self,
        group_id: &str,
        edge_node_id: &str,
        device_id: Option<&str>,
        ingest_ns: i64,
        _reason: &str,
        report: &mut IngestReport,
    ) {
        for (pid, pt) in &mut self.points {
            let match_node = pt.group_id.as_deref() == Some(group_id)
                && pt.edge_node_id.as_deref() == Some(edge_node_id);
            let match_dev = match device_id {
                Some(d) => pt.device_id.as_deref() == Some(d),
                None => true,
            };
            if match_node
                && match_dev
                && let Ok(stale_sample) = TelemetrySample::new(
                    pt.sample.tenant_id.clone(),
                    pt.sample.tag_id.clone(),
                    pt.sample.source_id.clone(),
                    ingest_ns,
                    ingest_ns,
                    ClockOrigin::GatewayIngestFallback,
                    DataQuality::Stale,
                    ProtocolStatusCode(0x8002_0000),
                    pt.sample.unit.clone(),
                    TypedValue::Null,
                )
            {
                pt.sample = stale_sample;
                report.updated_point_ids.push(pid.clone());
            }
        }
    }

    fn ingest_raw_topic_message(
        &mut self,
        topic: &str,
        payload: &[u8],
        ingest_ns: i64,
    ) -> IngestReport {
        let safe_topic = UntrustedIndustrialText::from_raw(topic)
            .safe_rendered()
            .to_string();
        let point_id = sanitize_raw_topic_id(&safe_topic);
        if point_id.is_empty() {
            return IngestReport::default();
        }
        if !self.points.contains_key(&point_id) && self.points.len() >= self.max_tracked_metrics {
            self.dropped_over_capacity_count += 1;
            return IngestReport::default();
        }
        let Ok(tag_id) = TagId::new(&point_id) else {
            return IngestReport::default();
        };

        let raw_str = String::from_utf8_lossy(payload);
        let (value, unit, src_ts_ns, clock_origin, type_label) =
            parse_raw_payload(raw_str.trim(), ingest_ns);

        let Ok(sample) = TelemetrySample::new(
            self.tenant_id.clone(),
            tag_id,
            self.source_id.clone(),
            src_ts_ns,
            ingest_ns,
            clock_origin,
            DataQuality::Good,
            ProtocolStatusCode(0),
            unit,
            value,
        ) else {
            return IngestReport::default();
        };

        self.points.insert(
            point_id.clone(),
            TrackedMqttPoint {
                point_id: point_id.clone(),
                display_name: UntrustedIndustrialText::from_raw(&safe_topic),
                data_type_label: type_label,
                group_id: None,
                edge_node_id: None,
                device_id: None,
                sample,
            },
        );

        IngestReport {
            updated_point_ids: vec![point_id],
            ..Default::default()
        }
    }
}

fn extract_bd_seq(metrics: &[sparkplug_pb::payload::Metric]) -> Option<u64> {
    metrics.iter().find_map(|m| {
        if m.name.as_deref() == Some("bdSeq") {
            match m.value {
                Some(sparkplug_pb::payload::metric::Value::LongValue(v)) => Some(v),
                Some(sparkplug_pb::payload::metric::Value::IntValue(v)) => Some(u64::from(v)),
                _ => None,
            }
        } else {
            None
        }
    })
}

fn extract_eng_unit(props: Option<&sparkplug_pb::payload::PropertySet>) -> Option<EngineeringUnit> {
    let ps = props?;
    for (idx, k) in ps.keys.iter().enumerate() {
        let lower = k.trim().to_ascii_lowercase();
        if matches!(lower.as_str(), "engunit" | "engineeringunit" | "unit")
            && let Some(pv) = ps.values.get(idx)
            && !pv.is_null.unwrap_or(false)
            && let Some(sparkplug_pb::payload::property_value::Value::StringValue(ref u)) = pv.value
        {
            let clean = UntrustedIndustrialText::from_raw(u)
                .safe_rendered()
                .to_string();
            if let Ok(eu) = EngineeringUnit::new(clean) {
                return Some(eu);
            }
        }
    }
    None
}

fn decode_metric_value(
    m: &sparkplug_pb::payload::Metric,
    datatype: u32,
) -> (DataQuality, TypedValue, String) {
    if m.is_null.unwrap_or(false) || m.value.is_none() {
        return (
            DataQuality::BadData,
            TypedValue::Null,
            format!("spb_type_{datatype}_null"),
        );
    }
    match &m.value {
        Some(sparkplug_pb::payload::metric::Value::IntValue(v)) => {
            let signed = matches!(datatype, 1..=3);
            let i = if signed {
                match datatype {
                    1 => i64::from(*v as i8),
                    2 => i64::from(*v as i16),
                    _ => i64::from(*v as i32),
                }
            } else {
                i64::from(*v)
            };
            (DataQuality::Good, TypedValue::I64(i), "int".into())
        }
        Some(sparkplug_pb::payload::metric::Value::LongValue(v)) => {
            if matches!(datatype, 4) {
                (DataQuality::Good, TypedValue::I64(*v as i64), "i64".into())
            } else if let Ok(signed) = i64::try_from(*v) {
                (DataQuality::Good, TypedValue::I64(signed), "u64".into())
            } else {
                (
                    DataQuality::Good,
                    TypedValue::F64(*v as f64),
                    "u64_f64".into(),
                )
            }
        }
        Some(sparkplug_pb::payload::metric::Value::FloatValue(v)) => {
            let d = f64::from(*v);
            if d.is_finite() {
                (DataQuality::Good, TypedValue::F64(d), "f32".into())
            } else {
                (
                    DataQuality::BadData,
                    TypedValue::Null,
                    "f32_non_finite".into(),
                )
            }
        }
        Some(sparkplug_pb::payload::metric::Value::DoubleValue(v)) => {
            if v.is_finite() {
                (DataQuality::Good, TypedValue::F64(*v), "f64".into())
            } else {
                (
                    DataQuality::BadData,
                    TypedValue::Null,
                    "f64_non_finite".into(),
                )
            }
        }
        Some(sparkplug_pb::payload::metric::Value::BooleanValue(v)) => {
            (DataQuality::Good, TypedValue::Bool(*v), "bool".into())
        }
        Some(sparkplug_pb::payload::metric::Value::StringValue(s)) => (
            DataQuality::Good,
            TypedValue::Text(UntrustedIndustrialText::from_raw(s)),
            "string".into(),
        ),
        Some(sparkplug_pb::payload::metric::Value::BytesValue(_)) => (
            DataQuality::Uncertain,
            TypedValue::Null,
            "bytes_unsupported".into(),
        ),
        None => (DataQuality::BadData, TypedValue::Null, "null".into()),
    }
}

fn make_sparkplug_point_id(
    group_id: &str,
    edge_node_id: &str,
    device_id: Option<&str>,
    metric_name: &str,
) -> String {
    let raw = match device_id {
        Some(d) => format!("spb.{group_id}.{edge_node_id}.{d}.{metric_name}"),
        None => format!("spb.{group_id}.{edge_node_id}.{metric_name}"),
    };
    sanitize_raw_topic_id(&raw)
}

fn sanitize_raw_topic_id(raw: &str) -> String {
    let mapped: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':') {
                c
            } else {
                '_'
            }
        })
        .take(128)
        .collect();
    mapped.trim_matches('_').to_string()
}

fn parse_raw_payload(
    raw: &str,
    ingest_ns: i64,
) -> (
    TypedValue,
    Option<EngineeringUnit>,
    i64,
    ClockOrigin,
    String,
) {
    if let Ok(json_val) = serde_json::from_str::<serde_json::Value>(raw)
        && let Some(obj) = json_val.as_object()
        && let Some(val_field) = obj.get("value")
    {
        let unit = obj.get("unit").and_then(|u| u.as_str()).and_then(|u| {
            EngineeringUnit::new(UntrustedIndustrialText::from_raw(u).safe_rendered()).ok()
        });
        let (ts, origin) = obj
            .get("timestamp_ms")
            .and_then(|t| t.as_i64())
            .map_or((ingest_ns, ClockOrigin::GatewayIngestFallback), |ms| {
                (ms.saturating_mul(1_000_000), ClockOrigin::ProtocolSource)
            });
        let (tv, lbl) = json_scalar_to_typed(val_field);
        return (tv, unit, ts, origin, lbl);
    }

    if let Ok(b) = raw.parse::<bool>() {
        return (
            TypedValue::Bool(b),
            None,
            ingest_ns,
            ClockOrigin::GatewayIngestFallback,
            "bool".into(),
        );
    }
    if let Ok(i) = raw.parse::<i64>() {
        return (
            TypedValue::I64(i),
            None,
            ingest_ns,
            ClockOrigin::GatewayIngestFallback,
            "i64".into(),
        );
    }
    if let Ok(f) = raw.parse::<f64>()
        && f.is_finite()
    {
        return (
            TypedValue::F64(f),
            None,
            ingest_ns,
            ClockOrigin::GatewayIngestFallback,
            "f64".into(),
        );
    }

    (
        TypedValue::Text(UntrustedIndustrialText::from_raw(raw)),
        None,
        ingest_ns,
        ClockOrigin::GatewayIngestFallback,
        "text".into(),
    )
}

fn json_scalar_to_typed(v: &serde_json::Value) -> (TypedValue, String) {
    match v {
        serde_json::Value::Bool(b) => (TypedValue::Bool(*b), "bool".into()),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                (TypedValue::I64(i), "i64".into())
            } else if let Some(f) = n.as_f64().filter(|f| f.is_finite()) {
                (TypedValue::F64(f), "f64".into())
            } else {
                (TypedValue::Null, "null".into())
            }
        }
        serde_json::Value::String(s) => (
            TypedValue::Text(UntrustedIndustrialText::from_raw(s)),
            "string".into(),
        ),
        _ => (
            TypedValue::Text(UntrustedIndustrialText::from_raw(v.to_string())),
            "json".into(),
        ),
    }
}
