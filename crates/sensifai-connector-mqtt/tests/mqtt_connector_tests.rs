use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use prost::Message;
use sensifai_connector_mqtt::service::MqttRuntimeHealth;
use sensifai_connector_mqtt::sparkplug_pb::Payload;
use sensifai_connector_mqtt::sparkplug_pb::payload::{
    Metric, PropertySet, PropertyValue, metric, property_value,
};
use sensifai_connector_mqtt::{
    MqttWorkerIdentity, PassiveMqttConnectorService, PassiveMqttStore, run_passive_mqtt_consumer,
};
use sensifai_connector_proto::pb::industrial_connector_server::IndustrialConnector;
use sensifai_connector_proto::pb::*;
use sensifai_connector_proto::{CONTRACT_VERSION_V1, MqttConsumerConfig, MqttProtocolVersion};
use sensifai_domain::{DataQuality as DomainQuality, SourceId, TenantId, TypedValue};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{RwLock, broadcast, watch};
use tokio_stream::StreamExt;
use tonic::Request;

fn encode_bd_seq_metric(bd_seq: u64) -> Metric {
    Metric {
        name: Some("bdSeq".into()),
        datatype: Some(8),
        value: Some(metric::Value::LongValue(bd_seq)),
        ..Default::default()
    }
}

fn build_spb_nbirth(bd_seq: u64) -> Vec<u8> {
    Payload {
        timestamp: Some(1_700_000_000_000),
        seq: Some(0),
        metrics: vec![
            encode_bd_seq_metric(bd_seq),
            Metric {
                name: Some("Node_Scan_Rate_Ms".into()),
                alias: Some(10),
                timestamp: Some(1_700_000_000_123),
                datatype: Some(3),
                value: Some(metric::Value::IntValue(500)),
                ..Default::default()
            },
        ],
        ..Default::default()
    }
    .encode_to_vec()
}

fn build_spb_dbirth(seq: u64, temp: f32) -> Vec<u8> {
    Payload {
        timestamp: Some(1_700_000_001_000),
        seq: Some(seq),
        metrics: vec![
            Metric {
                name: Some("Reactor_Temp".into()),
                alias: Some(42),
                timestamp: Some(1_700_000_001_500),
                datatype: Some(9),
                properties: Some(PropertySet {
                    keys: vec!["engUnit".into()],
                    values: vec![PropertyValue {
                        r#type: Some(12),
                        value: Some(property_value::Value::StringValue("degC".into())),
                        ..Default::default()
                    }],
                }),
                value: Some(metric::Value::FloatValue(temp)),
                ..Default::default()
            },
            Metric {
                name: Some("Vendor_Note".into()),
                alias: Some(43),
                timestamp: Some(1_700_000_001_500),
                datatype: Some(12),
                value: Some(metric::Value::StringValue("Line\u{202E}Injected".into())),
                ..Default::default()
            },
        ],
        ..Default::default()
    }
    .encode_to_vec()
}

fn build_spb_ddata_alias(seq: u64, alias: u64, temp: f32) -> Vec<u8> {
    Payload {
        timestamp: Some(1_700_000_002_000),
        seq: Some(seq),
        metrics: vec![Metric {
            alias: Some(alias),
            timestamp: Some(1_700_000_002_250),
            datatype: Some(9),
            value: Some(metric::Value::FloatValue(temp)),
            ..Default::default()
        }],
        ..Default::default()
    }
    .encode_to_vec()
}

fn build_spb_ndeath(bd_seq: u64) -> Vec<u8> {
    Payload {
        timestamp: Some(1_700_000_009_000),
        metrics: vec![encode_bd_seq_metric(bd_seq)],
        ..Default::default()
    }
    .encode_to_vec()
}

#[test]
fn sparkplug_passive_lifecycle_handles_aliases_seq_gaps_stale_ndeath_ddeath_and_commands() {
    let mut store = PassiveMqttStore::new(
        TenantId::new("tenant-a").unwrap(),
        SourceId::new("mqtt-spb-1").unwrap(),
        64,
    );

    // 1. Malicious command/STATE topics are ignored structurally
    let cmd = store.ingest_message(
        "spBv1.0/plant1/NCMD/edge01",
        &build_spb_ndeath(0),
        100,
        true,
    );
    assert!(cmd.ignored_command_topic);
    assert_eq!(store.ignored_command_messages, 1);

    // 2. NBIRTH with bdSeq=7, seq=0 initializes session cleanly
    let nb = store.ingest_message(
        "spBv1.0/plant1/NBIRTH/edge01",
        &build_spb_nbirth(7),
        200,
        true,
    );
    assert!(!nb.seq_out_of_sync);
    assert!(
        nb.updated_point_ids
            .contains(&"spb.plant1.edge01.Node_Scan_Rate_Ms".into())
    );

    // 3. DBIRTH (seq=1) binds alias=42 + unit degC + sanitizes bidi control char U+202E
    let db = store.ingest_message(
        "spBv1.0/plant1/DBIRTH/edge01/boiler1",
        &build_spb_dbirth(1, 84.5),
        300,
        true,
    );
    assert!(!db.seq_out_of_sync);
    let note = store
        .points()
        .get("spb.plant1.edge01.boiler1.Vendor_Note")
        .unwrap();
    if let TypedValue::Text(ref t) = note.sample.value {
        assert!(!t.safe_rendered().contains('\u{202E}'));
    } else {
        panic!("expected sanitized text metric");
    }

    // 4. DDATA by alias-only (seq=2) resolves alias=42 -> Reactor_Temp + retains unit degC
    let dd = store.ingest_message(
        "spBv1.0/plant1/DDATA/edge01/boiler1",
        &build_spb_ddata_alias(2, 42, 91.25),
        400,
        true,
    );
    assert!(!dd.seq_out_of_sync);
    let temp = store
        .points()
        .get("spb.plant1.edge01.boiler1.Reactor_Temp")
        .unwrap();
    assert_eq!(temp.sample.unit.as_ref().unwrap().as_str(), "degC");
    assert_eq!(temp.sample.value, TypedValue::F64(f64::from(91.25_f32)));

    // 5. Unknown alias is safely dropped without panic
    let unk = store.ingest_message(
        "spBv1.0/plant1/DDATA/edge01/boiler1",
        &build_spb_ddata_alias(3, 9999, 1.0),
        450,
        true,
    );
    assert_eq!(unk.unknown_aliases_skipped, 1);

    // 6. Sequence gap (expected 4, got 9) flags OutOfSync passively (zero NCMD Rebirth!)
    let gap = store.ingest_message(
        "spBv1.0/plant1/DDATA/edge01/boiler1",
        &build_spb_ddata_alias(9, 42, 92.0),
        500,
        true,
    );
    assert!(gap.seq_out_of_sync);
    assert!(store.any_out_of_sync());
    assert_eq!(store.total_seq_gaps(), 1);

    // 7. Stale LWT NDEATH (bdSeq=6 != active 7) MUST BE IGNORED
    let stale_nd = store.ingest_message(
        "spBv1.0/plant1/NDEATH/edge01",
        &build_spb_ndeath(6),
        600,
        true,
    );
    assert!(stale_nd.stale_ndeath_ignored);
    assert_eq!(store.total_stale_ndeaths_ignored(), 1);
    assert_eq!(
        store
            .points()
            .get("spb.plant1.edge01.Node_Scan_Rate_Ms")
            .unwrap()
            .sample
            .quality,
        DomainQuality::Good
    );

    // 8. DDEATH marks only boiler1 points Stale + Null; edge node point remains Good
    let ddeath = store.ingest_message("spBv1.0/plant1/DDEATH/edge01/boiler1", &[], 700, true);
    assert!(
        ddeath
            .updated_point_ids
            .iter()
            .any(|p| p.contains("boiler1"))
    );
    let temp_stale = store
        .points()
        .get("spb.plant1.edge01.boiler1.Reactor_Temp")
        .unwrap();
    assert_eq!(temp_stale.sample.quality, DomainQuality::Stale);
    assert_eq!(temp_stale.sample.value, TypedValue::Null);
    assert_eq!(
        store
            .points()
            .get("spb.plant1.edge01.Node_Scan_Rate_Ms")
            .unwrap()
            .sample
            .quality,
        DomainQuality::Good
    );

    // 9. Matching NDEATH (bdSeq=7) transitions edge node points to Stale + Null
    let nd = store.ingest_message(
        "spBv1.0/plant1/NDEATH/edge01",
        &build_spb_ndeath(7),
        800,
        true,
    );
    assert!(!nd.stale_ndeath_ignored);
    assert_eq!(
        store
            .points()
            .get("spb.plant1.edge01.Node_Scan_Rate_Ms")
            .unwrap()
            .sample
            .quality,
        DomainQuality::Stale
    );
}

#[test]
fn passive_mqtt_source_contains_zero_publish_calls() {
    let manifest_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    for file in [
        "src/lib.rs",
        "src/client.rs",
        "src/service.rs",
        "src/sparkplug.rs",
        "src/main.rs",
    ] {
        let content = std::fs::read_to_string(manifest_dir.join(file)).unwrap();
        assert!(
            !content.contains(".publish(") && !content.contains(".try_publish("),
            "forbidden MQTT publish method found in `{file}`"
        );
    }
}

fn encode_varint(mut len: usize, out: &mut Vec<u8>) {
    loop {
        let mut b = (len % 128) as u8;
        len /= 128;
        if len > 0 {
            b |= 0x80;
        }
        out.push(b);
        if len == 0 {
            break;
        }
    }
}

fn build_server_publish_packet(topic: &str, payload: &[u8], is_v5: bool) -> Vec<u8> {
    let mut body = Vec::new();
    let tb = topic.as_bytes();
    body.extend_from_slice(&(tb.len() as u16).to_be_bytes());
    body.extend_from_slice(tb);
    if is_v5 {
        // MQTT 5.0 Properties length = 0
        body.push(0x00);
    }
    body.extend_from_slice(payload);
    let mut pkt = vec![0x30u8];
    encode_varint(body.len(), &mut pkt);
    pkt.extend_from_slice(&body);
    pkt
}

async fn read_mqtt_packet(sock: &mut tokio::net::TcpStream) -> Option<(u8, Vec<u8>)> {
    let first = sock.read_u8().await.ok()?;
    let mut mul = 1usize;
    let mut rem_len = 0usize;
    loop {
        let b = sock.read_u8().await.ok()?;
        rem_len += usize::from(b & 0x7f) * mul;
        if (b & 0x80) == 0 {
            break;
        }
        mul *= 128;
    }
    let mut body = vec![0u8; rem_len];
    if rem_len > 0 {
        sock.read_exact(&mut body).await.ok()?;
    }
    Some((first, body))
}

async fn spawn_loopback_passive_mqtt_broker(
    is_v5: bool,
    messages_to_push: Vec<(String, Vec<u8>)>,
) -> (u16, Arc<AtomicBool>, tokio::task::JoinHandle<()>) {
    let saw_client_publish = Arc::new(AtomicBool::new(false));
    let saw_flag = Arc::clone(&saw_client_publish);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let handle = tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut pushed = false;
            while let Some((hdr, body)) = read_mqtt_packet(&mut sock).await {
                let ptype = hdr >> 4;
                match ptype {
                    // CONNECT
                    1 => {
                        let ack: &[u8] = if is_v5 {
                            &[0x20, 0x03, 0x00, 0x00, 0x00]
                        } else {
                            &[0x20, 0x02, 0x00, 0x00]
                        };
                        if sock.write_all(ack).await.is_err() {
                            break;
                        }
                    }
                    // PUBLISH from client (MUST NEVER HAPPEN!)
                    3 => {
                        saw_flag.store(true, Ordering::SeqCst);
                    }
                    // SUBSCRIBE
                    8 => {
                        let pkid_hi = body.first().copied().unwrap_or(0);
                        let pkid_lo = body.get(1).copied().unwrap_or(1);
                        let suback: Vec<u8> = if is_v5 {
                            vec![0x90, 0x04, pkid_hi, pkid_lo, 0x00, 0x01]
                        } else {
                            vec![0x90, 0x03, pkid_hi, pkid_lo, 0x01]
                        };
                        if sock.write_all(&suback).await.is_err() {
                            break;
                        }
                        if !pushed {
                            pushed = true;
                            for (topic, payload) in &messages_to_push {
                                let pkt = build_server_publish_packet(topic, payload, is_v5);
                                if sock.write_all(&pkt).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    // PINGREQ
                    12 => {
                        let _ = sock.write_all(&[0xD0, 0x00]).await;
                    }
                    // DISCONNECT
                    14 => break,
                    _ => {}
                }
            }
        }
    });
    (port, saw_client_publish, handle)
}

#[tokio::test]
async fn live_mqtt311_sparkplug_and_mqtt50_passive_consumers_ingest_without_publishing() {
    // Part A: Live MQTT 3.1.1 + Sparkplug B v3.0 protobuf over wire
    let (v4_port, v4_saw_pub, v4_broker) = spawn_loopback_passive_mqtt_broker(
        false,
        vec![
            ("spBv1.0/plant1/NBIRTH/edge01".into(), build_spb_nbirth(11)),
            (
                "spBv1.0/plant1/DBIRTH/edge01/boiler1".into(),
                build_spb_dbirth(1, 77.5),
            ),
            (
                "spBv1.0/plant1/DDATA/edge01/boiler1".into(),
                build_spb_ddata_alias(2, 42, 79.25),
            ),
        ],
    )
    .await;

    let tenant = TenantId::new("tenant-a").unwrap();
    let source = SourceId::new("mqtt-spb-v4").unwrap();
    let v4_cfg = MqttConsumerConfig {
        source_id: "mqtt-spb-v4".into(),
        protocol_version: MqttProtocolVersion::Mqtt311,
        broker_host: "127.0.0.1".into(),
        broker_port: v4_port,
        client_id: "sensifai-test-v4".into(),
        sparkplug_b_mode: true,
        ..MqttConsumerConfig::default()
    };
    let store = Arc::new(RwLock::new(PassiveMqttStore::new(
        tenant.clone(),
        source.clone(),
        128,
    )));
    let health = Arc::new(MqttRuntimeHealth::default());
    let (updates_tx, _) = broadcast::channel(64);
    let (shut_tx, shut_rx) = watch::channel(false);

    let svc = PassiveMqttConnectorService::new(
        MqttWorkerIdentity {
            connector_id: "sensifai-mqtt-consumer".into(),
            connector_version: "0.1.0".into(),
            self_sha256: "abc".into(),
            tenant_id: tenant.clone(),
            source_id: source.clone(),
        },
        v4_cfg.clone(),
        Arc::clone(&store),
        Arc::clone(&health),
        updates_tx.clone(),
    )
    .unwrap();

    // Open gRPC Subscribe stream before wire ingestion finishes
    let mut sub_stream = svc
        .subscribe(Request::new(SubscribeRequest {
            source_id: "mqtt-spb-v4".into(),
            point_ids: vec!["spb.plant1.edge01.boiler1.Reactor_Temp".into()],
            publishing_interval_ms: 100,
            ..Default::default()
        }))
        .await
        .unwrap()
        .into_inner();

    let bg = tokio::spawn(run_passive_mqtt_consumer(
        v4_cfg,
        Arc::clone(&store),
        Arc::clone(&health),
        updates_tx,
        shut_rx,
    ));

    let first_ev = tokio::time::timeout(Duration::from_secs(3), sub_stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(first_ev.points[0].engineering_unit, "degC");

    // Wait briefly for DDATA alias update to land
    tokio::time::sleep(Duration::from_millis(80)).await;
    let batch = svc
        .read_batch(Request::new(ReadBatchRequest {
            source_id: "mqtt-spb-v4".into(),
            point_ids: vec!["spb.plant1.edge01.boiler1.Reactor_Temp".into()],
        }))
        .await
        .unwrap()
        .into_inner();
    assert!(matches!(
        batch.points[0].value,
        Some(data_point::Value::Float64Val(v)) if (v - f64::from(79.25_f32)).abs() < 1e-5
    ));
    let hs = svc
        .handshake(Request::new(HandshakeRequest {
            gateway_version: "0.1.0".into(),
            require_read_only: true,
            expected_contract_version: CONTRACT_VERSION_V1.into(),
        }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(hs.protocol_family, "mqtt-sparkplug-b");
    assert!(!hs.capabilities.unwrap().supports_controlled_write);
    assert!(!v4_saw_pub.load(Ordering::SeqCst));

    let _ = shut_tx.send(true);
    let _ = bg.await;
    v4_broker.abort();

    // Part B: Live MQTT 5.0 passive JSON topic consumer
    let (v5_port, v5_saw_pub, v5_broker) = spawn_loopback_passive_mqtt_broker(
        true,
        vec![(
            "plant1/line2/kiln_power_kw".into(),
            br#"{"value": 412.5, "unit": "kW", "timestamp_ms": 1700000010000}"#.to_vec(),
        )],
    )
    .await;

    let v5_source = SourceId::new("mqtt-v5-json").unwrap();
    let v5_cfg = MqttConsumerConfig {
        source_id: "mqtt-v5-json".into(),
        protocol_version: MqttProtocolVersion::Mqtt50,
        broker_host: "127.0.0.1".into(),
        broker_port: v5_port,
        client_id: "sensifai-test-v5".into(),
        sparkplug_b_mode: false,
        topic_filters: vec!["plant1/line2/#".into()],
        ..MqttConsumerConfig::default()
    };
    let v5_store = Arc::new(RwLock::new(PassiveMqttStore::new(
        tenant.clone(),
        v5_source.clone(),
        128,
    )));
    let v5_health = Arc::new(MqttRuntimeHealth::default());
    let (v5_tx, _) = broadcast::channel(64);
    let (v5_shut_tx, v5_shut_rx) = watch::channel(false);

    let v5_svc = PassiveMqttConnectorService::new(
        MqttWorkerIdentity {
            connector_id: "sensifai-mqtt-consumer".into(),
            connector_version: "0.1.0".into(),
            self_sha256: "abc".into(),
            tenant_id: tenant,
            source_id: v5_source,
        },
        v5_cfg.clone(),
        Arc::clone(&v5_store),
        Arc::clone(&v5_health),
        v5_tx.clone(),
    )
    .unwrap();

    let v5_bg = tokio::spawn(run_passive_mqtt_consumer(
        v5_cfg,
        Arc::clone(&v5_store),
        Arc::clone(&v5_health),
        v5_tx,
        v5_shut_rx,
    ));

    tokio::time::sleep(Duration::from_millis(120)).await;
    let br = v5_svc
        .browse(Request::new(BrowseRequest {
            source_id: "mqtt-v5-json".into(),
            page_size: 50,
            ..Default::default()
        }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(br.nodes.len(), 1);
    assert_eq!(br.nodes[0].engineering_unit, "kW");

    let v5_batch = v5_svc
        .read_batch(Request::new(ReadBatchRequest {
            source_id: "mqtt-v5-json".into(),
            point_ids: vec![br.nodes[0].node_id.clone()],
        }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        v5_batch.points[0].value,
        Some(data_point::Value::Float64Val(412.5))
    );
    assert!(!v5_saw_pub.load(Ordering::SeqCst));

    let _ = v5_shut_tx.send(true);
    let _ = v5_bg.await;
    v5_broker.abort();
}
