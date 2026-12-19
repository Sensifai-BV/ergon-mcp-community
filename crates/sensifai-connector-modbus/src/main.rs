#![forbid(unsafe_code)]

use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use sensifai_connector_modbus::{
    ModbusConnectorService, ModbusWorkerIdentity, TokioModbusTcpTransport, tls802,
};
use sensifai_connector_proto::pb::industrial_connector_server::IndustrialConnectorServer;
use sensifai_connector_proto::{ModbusEndpointMode, ModbusTcpConfig};
use sensifai_domain::{SourceId, TenantId};
use sensifai_modbus_map::ModbusDeviceMap;
use sha2::{Digest, Sha256};
use tokio::net::UnixListener;
use tokio_stream::wrappers::UnixListenerStream;

struct CliArgs {
    uds: PathBuf,
    modbus_addr: SocketAddr,
    map_yaml: PathBuf,
    source_id: String,
    tenant_id: String,
    connector_id: String,
    connector_version: String,
    unit_id: Option<u8>,
    timeout_ms: u64,
    min_poll_ms: u64,
    tls_ca_pem: Option<PathBuf>,
    tls_client_cert_pem: Option<PathBuf>,
    tls_client_key_pem: Option<PathBuf>,
    tls_expected_san: Option<String>,
}

fn parse_args() -> Result<CliArgs, String> {
    let mut uds: Option<PathBuf> = None;
    let mut modbus_addr: SocketAddr = "127.0.0.1:502".parse().map_err(|e| format!("{e}"))?;
    let mut map_yaml: Option<PathBuf> = None;
    let mut source_id = "modbus-plc-1".to_string();
    let mut tenant_id = "tenant-default".to_string();
    let mut connector_id = "sensifai-modbus-tcp".to_string();
    let mut connector_version = env!("CARGO_PKG_VERSION").to_string();
    let mut unit_id: Option<u8> = None;
    let mut timeout_ms = 1_500u64;
    let mut min_poll_ms = 500u64;
    let mut tls_ca_pem: Option<PathBuf> = None;
    let mut tls_client_cert_pem: Option<PathBuf> = None;
    let mut tls_client_key_pem: Option<PathBuf> = None;
    let mut tls_expected_san: Option<String> = None;

    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        let val = it
            .next()
            .ok_or_else(|| format!("missing argument value for `{flag}`"))?;
        match flag.as_str() {
            "--uds" => uds = Some(PathBuf::from(val)),
            "--modbus-addr" => {
                modbus_addr = val
                    .parse()
                    .map_err(|e| format!("invalid --modbus-addr `{val}`: {e}"))?;
            }
            "--map-yaml" => map_yaml = Some(PathBuf::from(val)),
            "--source-id" => source_id = val,
            "--tenant-id" => tenant_id = val,
            "--connector-id" => connector_id = val,
            "--connector-version" => connector_version = val,
            "--unit-id" => {
                unit_id = Some(
                    val.parse()
                        .map_err(|e| format!("invalid --unit-id `{val}`: {e}"))?,
                );
            }
            "--timeout-ms" => {
                timeout_ms = val
                    .parse()
                    .map_err(|e| format!("invalid --timeout-ms `{val}`: {e}"))?;
            }
            "--min-poll-ms" => {
                min_poll_ms = val
                    .parse()
                    .map_err(|e| format!("invalid --min-poll-ms `{val}`: {e}"))?;
            }
            "--tls-ca" => tls_ca_pem = Some(PathBuf::from(val)),
            "--tls-client-cert" => tls_client_cert_pem = Some(PathBuf::from(val)),
            "--tls-client-key" => tls_client_key_pem = Some(PathBuf::from(val)),
            "--tls-san" => tls_expected_san = Some(val),
            other => return Err(format!("unknown flag `{other}`")),
        }
    }

    Ok(CliArgs {
        uds: uds.ok_or_else(|| "--uds <path> is required".to_string())?,
        modbus_addr,
        map_yaml: map_yaml.ok_or_else(|| "--map-yaml <path> is required".to_string())?,
        source_id,
        tenant_id,
        connector_id,
        connector_version,
        unit_id,
        timeout_ms,
        min_poll_ms,
        tls_ca_pem,
        tls_client_cert_pem,
        tls_client_key_pem,
        tls_expected_san,
    })
}

#[tokio::main(worker_threads = 2)]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = match parse_args() {
        Ok(a) => a,
        Err(msg) => {
            eprintln!("sensifai-modbus-tcp configuration error: {msg}");
            std::process::exit(2);
        }
    };

    let map = Arc::new(ModbusDeviceMap::from_yaml_file(&args.map_yaml)?);
    let effective_unit = args.unit_id.unwrap_or(map.default_unit_id);

    let endpoint_mode = match (
        &args.tls_ca_pem,
        &args.tls_client_cert_pem,
        &args.tls_client_key_pem,
    ) {
        (None, None, None) => ModbusEndpointMode::TcpPlaintext,
        (Some(ca), Some(cert), Some(key)) => ModbusEndpointMode::Tls802 {
            server_ca_pem_path: ca.display().to_string(),
            client_cert_pem_path: cert.display().to_string(),
            client_key_pem_path: key.display().to_string(),
            expected_server_san: args.tls_expected_san.clone(),
            reject_write_role_oids: true,
        },
        _ => {
            eprintln!(
                "sensifai-modbus-tcp configuration error: --tls-ca, --tls-client-cert, and --tls-client-key must all be supplied together"
            );
            std::process::exit(2);
        }
    };

    let config = ModbusTcpConfig {
        source_id: args.source_id.clone(),
        host: args.modbus_addr.ip().to_string(),
        port: args.modbus_addr.port(),
        unit_id: effective_unit,
        endpoint_mode: endpoint_mode.clone(),
        request_timeout_ms: args.timeout_ms,
        min_poll_interval_ms: args.min_poll_ms,
        max_registers_per_pdu: 125,
        max_coils_per_pdu: 2_000,
        max_register_coalesce_gap: 8,
        register_map_path: Some(args.map_yaml.display().to_string()),
    };
    config.validate()?;

    let exe_bytes = fs::read(
        std::env::args_os()
            .next()
            .map(PathBuf::from)
            .filter(|p| p.exists())
            .unwrap_or_else(|| std::env::current_exe().expect("current_exe")),
    )?;
    let self_sha256 = hex::encode(Sha256::digest(&exe_bytes));

    let transport = match &endpoint_mode {
        ModbusEndpointMode::TcpPlaintext => Arc::new(TokioModbusTcpTransport::new(
            args.modbus_addr,
            effective_unit,
            Duration::from_millis(args.timeout_ms),
        )),
        ModbusEndpointMode::Tls802 {
            server_ca_pem_path,
            client_cert_pem_path,
            client_key_pem_path,
            expected_server_san,
            reject_write_role_oids,
        } => {
            let profile = tls802::ModbusTls802ClientProfile::from_pem_files(
                std::path::Path::new(server_ca_pem_path),
                std::path::Path::new(client_cert_pem_path),
                std::path::Path::new(client_key_pem_path),
                expected_server_san.as_deref(),
                &args.modbus_addr.ip().to_string(),
                *reject_write_role_oids,
            )
            .map_err(|e| format!("TLS-802 initialization failed: {e}"))?;
            Arc::new(TokioModbusTcpTransport::new_tls802(
                args.modbus_addr,
                effective_unit,
                Duration::from_millis(args.timeout_ms),
                profile,
            ))
        }
    };

    let service = ModbusConnectorService::new(
        ModbusWorkerIdentity {
            connector_id: args.connector_id,
            connector_version: args.connector_version,
            self_sha256,
            tenant_id: TenantId::new(&args.tenant_id)?,
            source_id: SourceId::new(&args.source_id)?,
        },
        config,
        map,
        transport,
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
        .serve_with_incoming_shutdown(incoming, async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;

    Ok(())
}
