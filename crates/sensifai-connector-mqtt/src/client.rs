#![forbid(unsafe_code)]
//! Strictly passive MQTT 3.1.1 (`rumqttc-v4-next`) and MQTT 5.0 (`rumqttc-v5-next`)
//! async consumer event loops.
//!
//! Notice: neither `publish` nor `try_publish` is ever called anywhere in this module.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use sensifai_connector_proto::pb::DataPoint;
use sensifai_connector_proto::{
    MqttConsumerConfig, MqttProtocolVersion, domain_sample_to_pb_point,
};
use tokio::sync::{RwLock, broadcast, watch};

use crate::service::{MqttRuntimeHealth, PassiveMqttConnectorService};
use crate::sparkplug::PassiveMqttStore;
use crate::tls::build_mqtt_rustls_client_config;

pub async fn run_passive_mqtt_consumer(
    config: MqttConsumerConfig,
    store: Arc<RwLock<PassiveMqttStore>>,
    health: Arc<MqttRuntimeHealth>,
    updates_tx: broadcast::Sender<DataPoint>,
    shutdown: watch::Receiver<bool>,
) -> Result<(), String> {
    config.validate().map_err(|e| e.to_string())?;
    match config.protocol_version {
        MqttProtocolVersion::Mqtt311 => {
            run_v4_consumer(config, store, health, updates_tx, shutdown).await
        }
        MqttProtocolVersion::Mqtt50 => {
            run_v5_consumer(config, store, health, updates_tx, shutdown).await
        }
    }
}

fn load_rustls_transport_cfg(
    config: &MqttConsumerConfig,
) -> Result<Option<Arc<rustls::ClientConfig>>, String> {
    match &config.tls_ca_pem_path {
        Some(ca) => {
            let tls_cfg = build_mqtt_rustls_client_config(
                Path::new(ca),
                config.tls_client_cert_pem_path.as_deref().map(Path::new),
                config.tls_client_key_pem_path.as_deref().map(Path::new),
            )?;
            Ok(Some(tls_cfg))
        }
        None => Ok(None),
    }
}

async fn run_v4_consumer(
    config: MqttConsumerConfig,
    store: Arc<RwLock<PassiveMqttStore>>,
    health: Arc<MqttRuntimeHealth>,
    updates_tx: broadcast::Sender<DataPoint>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), String> {
    use rumqttc_v4::{
        AsyncClientBuilder, Event, Incoming, MqttOptions, QoS, TlsConfiguration, Transport,
    };

    let mut opts = MqttOptions::new(
        config.client_id.clone(),
        (config.broker_host.clone(), config.broker_port),
    );
    opts.set_keep_alive(config.keep_alive_secs);
    opts.set_clean_session(true);
    opts.set_max_packet_size(config.max_incoming_packet_bytes, 4_096);
    if let Some(tls_cfg) = load_rustls_transport_cfg(&config)? {
        opts.set_transport(Transport::Tls(TlsConfiguration::Rustls(tls_cfg)));
    }

    let (client, mut eventloop) = AsyncClientBuilder::new(opts)
        .capacity(64)
        .try_build()
        .map_err(|e| format!("MQTT v4 client build failed: {e}"))?;

    loop {
        if *shutdown.borrow() {
            break;
        }
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            ev = eventloop.poll() => {
                match ev {
                    Ok(Event::Incoming(Incoming::ConnAck(_))) => {
                        health.connected.store(true, Ordering::Relaxed);
                        if let Ok(mut g) = health.last_error.lock() {
                            *g = None;
                        }
                        for filter in &config.topic_filters {
                            if let Err(e) = client.subscribe(filter.clone(), QoS::AtLeastOnce).await {
                                record_error(&health, format!("MQTT v4 subscribe error: {e}"));
                            }
                        }
                    }
                    Ok(Event::Incoming(Incoming::Publish(p))) => {
                        let topic = String::from_utf8_lossy(&p.topic);
                        handle_incoming_publish(
                            &topic,
                            &p.payload,
                            &config,
                            &store,
                            &updates_tx,
                        )
                        .await;
                    }
                    Ok(_) => {}
                    Err(e) => {
                        health.connected.store(false, Ordering::Relaxed);
                        health.reconnects.fetch_add(1, Ordering::Relaxed);
                        record_error(&health, format!("MQTT v4 connection/poll error: {e}"));
                        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                    }
                }
            }
        }
    }
    health.connected.store(false, Ordering::Relaxed);
    Ok(())
}

async fn run_v5_consumer(
    config: MqttConsumerConfig,
    store: Arc<RwLock<PassiveMqttStore>>,
    health: Arc<MqttRuntimeHealth>,
    updates_tx: broadcast::Sender<DataPoint>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), String> {
    use rumqttc_v5::{
        AsyncClientBuilder, Event, Incoming, MqttOptions, QoS, TlsConfiguration, Transport,
    };

    let mut opts = MqttOptions::new(
        config.client_id.clone(),
        (config.broker_host.clone(), config.broker_port),
    );
    opts.set_keep_alive(config.keep_alive_secs);
    opts.set_clean_start(true);
    opts.set_max_packet_size(Some(config.max_incoming_packet_bytes as u32));
    if let Some(tls_cfg) = load_rustls_transport_cfg(&config)? {
        opts.set_transport(Transport::Tls(TlsConfiguration::Rustls(tls_cfg)));
    }

    let (client, mut eventloop) = AsyncClientBuilder::new(opts)
        .capacity(64)
        .try_build()
        .map_err(|e| format!("MQTT v5 client build failed: {e}"))?;

    loop {
        if *shutdown.borrow() {
            break;
        }
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            ev = eventloop.poll() => {
                match ev {
                    Ok(Event::Incoming(Incoming::ConnAck(_))) => {
                        health.connected.store(true, Ordering::Relaxed);
                        if let Ok(mut g) = health.last_error.lock() {
                            *g = None;
                        }
                        for filter in &config.topic_filters {
                            if let Err(e) = client.subscribe(filter.clone(), QoS::AtLeastOnce).await {
                                record_error(&health, format!("MQTT v5 subscribe error: {e}"));
                            }
                        }
                    }
                    Ok(Event::Incoming(Incoming::Publish(p))) => {
                        let topic = String::from_utf8_lossy(&p.topic);
                        handle_incoming_publish(
                            &topic,
                            &p.payload,
                            &config,
                            &store,
                            &updates_tx,
                        )
                        .await;
                    }
                    Ok(_) => {}
                    Err(e) => {
                        health.connected.store(false, Ordering::Relaxed);
                        health.reconnects.fetch_add(1, Ordering::Relaxed);
                        record_error(&health, format!("MQTT v5 connection/poll error: {e}"));
                        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                    }
                }
            }
        }
    }
    health.connected.store(false, Ordering::Relaxed);
    Ok(())
}

fn record_error(health: &MqttRuntimeHealth, msg: String) {
    if let Ok(mut g) = health.last_error.lock() {
        *g = Some(msg);
    }
}

async fn handle_incoming_publish(
    topic: &str,
    payload: &[u8],
    config: &MqttConsumerConfig,
    store: &Arc<RwLock<PassiveMqttStore>>,
    updates_tx: &broadcast::Sender<DataPoint>,
) {
    if payload.len() > config.max_incoming_packet_bytes {
        return;
    }
    let ingest_ns = PassiveMqttConnectorService::now_ns();
    let updated_dps = {
        let mut guard = store.write().await;
        let report = guard.ingest_message(topic, payload, ingest_ns, config.sparkplug_b_mode);
        let mut out = Vec::with_capacity(report.updated_point_ids.len());
        for pid in report.updated_point_ids {
            if let Some(pt) = guard.points().get(&pid) {
                out.push(domain_sample_to_pb_point(&pt.sample, ""));
            }
        }
        out
    };
    for dp in updated_dps {
        let _ = updates_tx.send(dp);
    }
}
