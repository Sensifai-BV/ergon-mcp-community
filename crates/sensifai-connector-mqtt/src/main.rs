#![forbid(unsafe_code)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;

use sensifai_connector_mqtt::{
    MqttWorkerIdentity, PassiveMqttConnectorService, PassiveMqttStore, run_passive_mqtt_consumer,
    service::MqttRuntimeHealth,
};
use sensifai_connector_proto::pb::industrial_connector_server::IndustrialConnectorServer;
use sensifai_connector_proto::{MqttConsumerConfig, MqttProtocolVersion};
use sensifai_domain::{SourceId, TenantId};
use sha2::{Digest, Sha256};
use tokio::net::UnixListener;
use tokio::sync::{RwLock, broadcast, watch};
use tokio_stream::wrappers::UnixListenerStream;

struct CliArgs {
    uds: PathBuf,
    broker_host: String,
    broker_port: u16,
    mqtt_version: MqttProtocolVersion,
    sparkplug: bool,
    topics: Vec<String>,
    source_id: String,
    tenant_id: String,
    connector_id: String,
    connector_version: String,
    client_id: String,
    tls_ca: Option<String>,
    tls_cert: Option<String>,
    tls_key: Option<String>,
}

fn parse_args() -> Result<CliArgs, String> {
    let mut uds: Option<PathBuf> = None;
    let mut broker_host = "127.0.0.1".to_string();
    let mut broker_port = 1883u16;
    let mut mqtt_version = MqttProtocolVersion::Mqtt50;
    let mut sparkplug = true;
    let mut topics: Vec<String> = Vec::new();
    let mut source_id = "mqtt-spb-1".to_string();
    let mut tenant_id = "tenant-default".to_string();
    let mut connector_id = "sensifai-mqtt-consumer".to_string();
    let mut connector_version = env!("CARGO_PKG_VERSION").to_string();
    let mut client_id = "sensifai-passive-ro".to_string();
    let mut tls_ca = None;
    let mut tls_cert = None;
    let mut tls_key = None;

    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        let val = it
            .next()
            .ok_or_else(|| format!("missing argument value for `{flag}`"))?;
        match flag.as_str() {
            "--uds" => uds = Some(PathBuf::from(val)),
            "--broker-host" => broker_host = val,
            "--broker-port" => {
                broker_port = val
                    .parse()
                    .map_err(|e| format!("invalid --broker-port `{val}`: {e}"))?;
            }
            "--mqtt-version" => {
                mqtt_version = match val.as_str() {
                    "3.1.1" | "v4" | "4" => MqttProtocolVersion::Mqtt311,
                    "5.0" | "5" | "v5" => MqttProtocolVersion::Mqtt50,
                    _ => return Err(format!("unsupported --mqtt-version `{val}`")),
                };
            }
            "--sparkplug" => {
                sparkplug = val
                    .parse()
                    .map_err(|e| format!("invalid --sparkplug `{val}`: {e}"))?;
            }
            "--topic" => topics.push(val),
            "--source-id" => source_id = val,
            "--tenant-id" => tenant_id = val,
            "--connector-id" => connector_id = val,
            "--connector-version" => connector_version = val,
            "--client-id" => client_id = val,
            "--tls-ca" => tls_ca = Some(val),
            "--tls-client-cert" => tls_cert = Some(val),
            "--tls-client-key" => tls_key = Some(val),
            other => return Err(format!("unknown flag `{other}`")),
        }
    }

    if topics.is_empty() {
        topics.push("spBv1.0/plant1/+/edge01/#".into());
    }

    Ok(CliArgs {
        uds: uds.ok_or_else(|| "--uds <path> is required".to_string())?,
        broker_host,
        broker_port,
        mqtt_version,
        sparkplug,
        topics,
        source_id,
        tenant_id,
        connector_id,
        connector_version,
        client_id,
        tls_ca,
        tls_cert,
        tls_key,
    })
}

#[tokio::main(worker_threads = 2)]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = match parse_args() {
        Ok(a) => a,
        Err(msg) => {
            eprintln!("sensifai-mqtt-consumer configuration error: {msg}");
            std::process::exit(2);
        }
    };

    let config = MqttConsumerConfig {
        source_id: args.source_id.clone(),
        protocol_version: args.mqtt_version,
        broker_host: args.broker_host,
        broker_port: args.broker_port,
        client_id: args.client_id,
        sparkplug_b_mode: args.sparkplug,
        passive_readonly_only: true,
        allow_command_topics: false,
        topic_filters: args.topics,
        tls_ca_pem_path: args.tls_ca,
        tls_client_cert_pem_path: args.tls_cert,
        tls_client_key_pem_path: args.tls_key,
        expected_server_san: None,
        keep_alive_secs: 30,
        max_incoming_packet_bytes: 512 * 1024,
        max_tracked_metrics: 4_096,
    };
    config.validate()?;

    let tenant_id = TenantId::new(&args.tenant_id)?;
    let source_id = SourceId::new(&args.source_id)?;
    let store = Arc::new(RwLock::new(PassiveMqttStore::new(
        tenant_id.clone(),
        source_id.clone(),
        config.max_tracked_metrics,
    )));
    let health = Arc::new(MqttRuntimeHealth::default());
    let (updates_tx, _) = broadcast::channel(256);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let bg_config = config.clone();
    let bg_store = Arc::clone(&store);
    let bg_health = Arc::clone(&health);
    let bg_tx = updates_tx.clone();
    tokio::spawn(async move {
        let _ = run_passive_mqtt_consumer(bg_config, bg_store, bg_health, bg_tx, shutdown_rx).await;
    });

    let exe_bytes = fs::read(
        std::env::args_os()
            .next()
            .map(PathBuf::from)
            .filter(|p| p.exists())
            .unwrap_or_else(|| std::env::current_exe().expect("current_exe")),
    )?;
    let self_sha256 = hex::encode(Sha256::digest(&exe_bytes));

    let service = PassiveMqttConnectorService::new(
        MqttWorkerIdentity {
            connector_id: args.connector_id,
            connector_version: args.connector_version,
            self_sha256,
            tenant_id,
            source_id,
        },
        config,
        store,
        health,
        updates_tx,
    )
    .map_err(|e| format!("service init failed: {e}"))?;

    let _ = fs::remove_file(&args.uds);
    if let Some(parent) = args.uds.parent() {
        fs::create_dir_all(parent)?;
    }
    let listener = UnixListener::bind(&args.uds)?;
    fs::set_permissions(&args.uds, fs::Permissions::from_mode(0o600))?;
    let incoming = UnixListenerStream::new(listener);

    tonic::transport::Server::builder()
        .add_service(IndustrialConnectorServer::new(service))
        .serve_with_incoming_shutdown(incoming, async move {
            let _ = tokio::signal::ctrl_c().await;
            let _ = shutdown_tx.send(true);
        })
        .await?;

    Ok(())
}
