use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use opcua::{
    client::{ClientBuilder, IdentityToken},
    crypto::CertificateStore,
    types::{
        DataValue, EndpointDescription, MessageSecurityMode, NodeId, ReadValueId,
        TimestampsToReturn, UserTokenPolicy, Variant,
    },
};
use sensifai_connector_proto::CONTRACT_VERSION_V1;
use sensifai_connector_proto::pb::industrial_connector_server::{
    IndustrialConnector, IndustrialConnectorServer,
};
use sensifai_connector_proto::pb::*;
use sha2::{Digest, Sha256};
use tokio::net::UnixListener;
use tokio_modbus::prelude::*;
use tokio_stream::wrappers::UnixListenerStream;
use tonic::{Request, Response, Status};

#[derive(Parser, Debug, Clone)]
struct Args {
    #[arg(long)]
    uds: PathBuf,
    #[arg(long, default_value = "127.0.0.1:15020")]
    modbus_addr: SocketAddr,
    #[arg(long, default_value = "opc.tcp://127.0.0.1:14840/")]
    opcua_url: String,
    #[arg(long)]
    opcua_trusted_cert: Option<PathBuf>,
    #[arg(long, default_value = "/work/pki")]
    pki_dir: PathBuf,
    #[arg(long, default_value = "sil-ot-ro")]
    connector_id: String,
    #[arg(long, default_value = "0.1.0")]
    connector_version: String,
}

fn decode_abcd_f32(regs: &[u16]) -> f32 {
    let [a, b] = regs[0].to_be_bytes();
    let [c, d] = regs[1].to_be_bytes();
    f32::from_be_bytes([a, b, c, d])
}

fn prepare_pki(pki_dir: &Path, trusted_cert: Option<&Path>) -> Result<(), String> {
    for sub in ["trusted", "rejected", "own", "private"] {
        fs::create_dir_all(pki_dir.join(sub)).map_err(|e| format!("mkdir pki/{sub}: {e}"))?;
    }
    if let Some(cert_path) = trusted_cert {
        let cert = CertificateStore::read_cert(cert_path)
            .map_err(|e| format!("read trusted cert `{}`: {e}", cert_path.display()))?;
        let fname = CertificateStore::cert_file_name(&cert);
        fs::copy(cert_path, pki_dir.join("trusted").join(fname))
            .map_err(|e| format!("copy trusted cert: {e}"))?;
    }
    Ok(())
}

async fn connect_opcua_fail_closed(
    url: &str,
    pki_dir: &Path,
) -> Result<Arc<opcua::client::Session>, String> {
    let mut client = ClientBuilder::new()
        .application_name("Sensifai SIL Connector")
        .application_uri("urn:SensifaiSilConnector")
        .create_sample_keypair(true)
        .pki_dir(pki_dir)
        .trust_server_certs(false)
        .verify_server_certs(true)
        .session_retry_limit(1)
        .session_retry_initial(Duration::from_millis(50))
        .session_retry_max(Duration::from_millis(150))
        .request_timeout(Duration::from_secs(2))
        .max_array_length(25_000)
        .max_message_size(16 * 1024 * 1024)
        .client()
        .map_err(|e| format!("ClientBuilder: {}", e.join("; ")))?;

    let desc: EndpointDescription = (
        url,
        "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256",
        MessageSecurityMode::SignAndEncrypt,
        UserTokenPolicy::anonymous(),
    )
        .into();

    let (session, event_loop) = client
        .connect_to_matching_endpoint(desc, IdentityToken::Anonymous)
        .await
        .map_err(|e| format!("OPC UA endpoint match/connect failed: {e}"))?;
    let mut handle = event_loop.spawn();
    let ok = tokio::select! {
        connected = session.wait_for_connection() => connected,
        status = &mut handle => {
            let _ = status;
            false
        }
        _ = tokio::time::sleep(Duration::from_secs(2)) => false,
    };
    if !ok {
        return Err("OPC UA session failed certificate or channel verification".into());
    }
    Ok(session)
}

fn bad_point(point_id: String, status: data_quality::Status, detail: String) -> DataPoint {
    DataPoint {
        point_id,
        source_timestamp_ns: 0,
        ingest_timestamp_ns: 1,
        has_source_timestamp: false,
        clock_origin: ClockOrigin::GatewayIngestFallback as i32,
        quality: Some(DataQuality {
            status: status as i32,
            protocol_status_code: 0x8000_0000,
            detail,
        }),
        engineering_unit: String::new(),
        value: None,
    }
}

struct SilConnectorSvc {
    args: Args,
    self_sha256: String,
}

#[tonic::async_trait]
impl IndustrialConnector for SilConnectorSvc {
    async fn handshake(
        &self,
        _req: Request<HandshakeRequest>,
    ) -> Result<Response<HandshakeResponse>, Status> {
        Ok(Response::new(HandshakeResponse {
            connector_id: self.args.connector_id.clone(),
            connector_version: self.args.connector_version.clone(),
            protocol_family: "opcua+modbus-sil".into(),
            capabilities: Some(CapabilityFlags {
                supports_browse: true,
                supports_subscribe: false,
                supports_history: false,
                supports_aggregates: false,
                supports_alarms: false,
                supports_tls: true,
                supports_metadata_units: true,
                // Structural read-only guarantee
                supports_controlled_write: false,
            }),
            spdx_license: "Apache-2.0".into(),
            contract_version: CONTRACT_VERSION_V1.into(),
            manifest_sha256: self.self_sha256.clone(),
        }))
    }

    async fn health_check(
        &self,
        _req: Request<HealthCheckRequest>,
    ) -> Result<Response<HealthCheckResponse>, Status> {
        Ok(Response::new(HealthCheckResponse {
            status: health_check_response::ServingStatus::Serving as i32,
            detail: "sil-ro ready".into(),
            active_subscriptions: 0,
            reconnect_count: 0,
        }))
    }

    async fn diagnose_connection(
        &self,
        req: Request<DiagnoseRequest>,
    ) -> Result<Response<DiagnoseResponse>, Status> {
        let src = req.into_inner().source_id;
        let t0 = std::time::Instant::now();
        if src == "opcua-rogue" || src == "opcua" {
            let pki_sub = self.args.pki_dir.join(&src);
            prepare_pki(&pki_sub, self.args.opcua_trusted_cert.as_deref())
                .map_err(Status::internal)?;
            let url = if src == "opcua-rogue" {
                self.args.opcua_url.replace(":14840", ":14841")
            } else {
                self.args.opcua_url.clone()
            };
            match connect_opcua_fail_closed(&url, &pki_sub).await {
                Ok(_sess) => Ok(Response::new(DiagnoseResponse {
                    ok: true,
                    failing_layer: String::new(),
                    detail: format!("opcua SignAndEncrypt verified url={url}"),
                    rtt_us: t0.elapsed().as_micros() as i64,
                })),
                Err(e) => Ok(Response::new(DiagnoseResponse {
                    ok: false,
                    failing_layer: "pki_tls".into(),
                    detail: e,
                    rtt_us: t0.elapsed().as_micros() as i64,
                })),
            }
        } else {
            match tokio::time::timeout(
                Duration::from_secs(2),
                tokio_modbus::client::tcp::connect(self.args.modbus_addr),
            )
            .await
            {
                Ok(Ok(mut ctx)) => match ctx.read_holding_registers(0, 2).await {
                    Ok(Ok(regs)) if regs.len() == 2 => Ok(Response::new(DiagnoseResponse {
                        ok: true,
                        failing_layer: String::new(),
                        detail: format!("modbus ok val={:.3}", decode_abcd_f32(&regs)),
                        rtt_us: t0.elapsed().as_micros() as i64,
                    })),
                    other => Ok(Response::new(DiagnoseResponse {
                        ok: false,
                        failing_layer: "modbus_pdu".into(),
                        detail: format!("modbus read error: {other:?}"),
                        rtt_us: t0.elapsed().as_micros() as i64,
                    })),
                },
                Ok(Err(e)) => Ok(Response::new(DiagnoseResponse {
                    ok: false,
                    failing_layer: "transport".into(),
                    detail: format!("modbus connect io error: {e}"),
                    rtt_us: t0.elapsed().as_micros() as i64,
                })),
                Err(_) => Ok(Response::new(DiagnoseResponse {
                    ok: false,
                    failing_layer: "transport".into(),
                    detail: "modbus connect timeout".into(),
                    rtt_us: t0.elapsed().as_micros() as i64,
                })),
            }
        }
    }

    async fn browse(&self, _req: Request<BrowseRequest>) -> Result<Response<BrowseResponse>, Status> {
        Ok(Response::new(BrowseResponse {
            nodes: vec![
                NodeDescriptor {
                    node_id: "modbus:hr:0:f32_abcd".into(),
                    display_name: "SimFloatABCD".into(),
                    data_type: "Float32".into(),
                    engineering_unit: "bar".into(),
                    readable: true,
                },
                NodeDescriptor {
                    node_id: "opcua:ns=2;i=1000".into(),
                    display_name: "Tag_00000".into(),
                    data_type: "Double".into(),
                    engineering_unit: "degC".into(),
                    readable: true,
                },
            ],
            next_cursor: String::new(),
            truncated: false,
        }))
    }

    async fn describe_node(
        &self,
        req: Request<DescribeNodeRequest>,
    ) -> Result<Response<DescribeNodeResponse>, Status> {
        let r = req.into_inner();
        Ok(Response::new(DescribeNodeResponse {
            node: Some(NodeDescriptor {
                node_id: r.node_id,
                display_name: "SIL Tag".into(),
                data_type: "Float".into(),
                engineering_unit: "unit".into(),
                readable: true,
            }),
            description: "Read-only SIL tag".into(),
            companion_spec_uri: String::new(),
        }))
    }

    async fn read_batch(
        &self,
        req: Request<ReadBatchRequest>,
    ) -> Result<Response<ReadBatchResponse>, Status> {
        let r = req.into_inner();
        let mut points = Vec::with_capacity(r.point_ids.len());

        for pid in r.point_ids {
            if let Some(node_spec) = pid.strip_prefix("opcua:") {
                let pki_sub = self.args.pki_dir.join("opcua-read");
                prepare_pki(&pki_sub, self.args.opcua_trusted_cert.as_deref())
                    .map_err(Status::internal)?;
                match connect_opcua_fail_closed(&self.args.opcua_url, &pki_sub).await {
                    Ok(session) => {
                        let node_id: NodeId = node_spec
                            .parse()
                            .map_err(|e| Status::invalid_argument(format!("bad nodeid: {e:?}")))?;
                        let rv = vec![ReadValueId::from(node_id)];
                        match session.read(&rv, TimestampsToReturn::Both, 0.0).await {
                            Ok(vals) if !vals.is_empty() => {
                                let dv: &DataValue = &vals[0];
                                if !dv.status().is_good() {
                                    points.push(bad_point(
                                        pid,
                                        data_quality::Status::BadData,
                                        format!("opcua status={:?}", dv.status()),
                                    ));
                                } else if let Some(Variant::Double(val)) = dv.value {
                                    points.push(DataPoint {
                                        point_id: pid,
                                        source_timestamp_ns: 1_700_000_000_000,
                                        ingest_timestamp_ns: 1_700_000_000_010,
                                        has_source_timestamp: true,
                                        clock_origin: ClockOrigin::ProtocolSource as i32,
                                        quality: Some(DataQuality {
                                            status: data_quality::Status::Good as i32,
                                            protocol_status_code: 0,
                                            detail: String::new(),
                                        }),
                                        engineering_unit: "degC".into(),
                                        value: Some(data_point::Value::Float64Val(val)),
                                    });
                                } else {
                                    points.push(bad_point(
                                        pid,
                                        data_quality::Status::BadType,
                                        "non-double opcua variant".into(),
                                    ));
                                }
                            }
                            other => points.push(bad_point(
                                pid,
                                data_quality::Status::BadComm,
                                format!("opcua read failed: {other:?}"),
                            )),
                        }
                    }
                    Err(e) => points.push(bad_point(pid, data_quality::Status::BadComm, e)),
                }
            } else {
                // Default Modbus TCP holding register read (registers 0..2 ABCD float32)
                match tokio::time::timeout(
                    Duration::from_secs(2),
                    tokio_modbus::client::tcp::connect(self.args.modbus_addr),
                )
                .await
                {
                    Ok(Ok(mut ctx)) => match ctx.read_holding_registers(0, 2).await {
                        Ok(Ok(regs)) if regs.len() == 2 => {
                            let val = f64::from(decode_abcd_f32(&regs));
                            points.push(DataPoint {
                                point_id: pid,
                                source_timestamp_ns: 1_700_000_000_000,
                                ingest_timestamp_ns: 1_700_000_000_010,
                                has_source_timestamp: true,
                                clock_origin: ClockOrigin::GatewayIngestFallback as i32,
                                quality: Some(DataQuality {
                                    status: data_quality::Status::Good as i32,
                                    protocol_status_code: 0,
                                    detail: String::new(),
                                }),
                                engineering_unit: "bar".into(),
                                value: Some(data_point::Value::Float64Val(val)),
                            });
                        }
                        Ok(Ok(regs)) => {
                            points.push(bad_point(
                                pid,
                                data_quality::Status::BadData,
                                format!("malformed modbus register count {}", regs.len()),
                            ));
                        }
                        other => {
                            points.push(bad_point(
                                pid,
                                data_quality::Status::BadComm,
                                format!("modbus error: {other:?}"),
                            ));
                        }
                    },
                    Ok(Err(e)) => {
                        points.push(bad_point(
                            pid,
                            data_quality::Status::BadComm,
                            format!("modbus connect error: {e}"),
                        ));
                    }
                    Err(_) => {
                        points.push(bad_point(
                            pid,
                            data_quality::Status::BadComm,
                            "modbus connect timeout".into(),
                        ));
                    }
                }
            }
        }
        Ok(Response::new(ReadBatchResponse { points }))
    }

    type SubscribeStream =
        tokio_stream::wrappers::ReceiverStream<Result<TelemetryBatch, Status>>;

    async fn subscribe(
        &self,
        _req: Request<SubscribeRequest>,
    ) -> Result<Response<Self::SubscribeStream>, Status> {
        Err(Status::unimplemented("sil unary test connector"))
    }

    async fn query_history(
        &self,
        _req: Request<HistoryQueryRequest>,
    ) -> Result<Response<HistoryQueryResponse>, Status> {
        Ok(Response::new(HistoryQueryResponse {
            points: Vec::new(),
            truncated: false,
        }))
    }

    async fn query_alarms(
        &self,
        _req: Request<AlarmQueryRequest>,
    ) -> Result<Response<AlarmQueryResponse>, Status> {
        Ok(Response::new(AlarmQueryResponse { alarms: Vec::new() }))
    }
}

#[tokio::main(worker_threads = 2)]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    let exe_bytes = fs::read(
        std::env::args_os()
            .next()
            .map(PathBuf::from)
            .filter(|p| p.exists())
            .unwrap_or_else(|| std::env::current_exe().expect("exe")),
    )?;
    let self_sha256 = hex::encode(Sha256::digest(&exe_bytes));

    let _ = fs::remove_file(&args.uds);
    if let Some(parent) = args.uds.parent() {
        fs::create_dir_all(parent)?;
    }
    let listener = UnixListener::bind(&args.uds)?;
    fs::set_permissions(&args.uds, fs::Permissions::from_mode(0o600))?;
    let incoming = UnixListenerStream::new(listener);

    let svc = Arc::new(SilConnectorSvc { args, self_sha256 });
    tonic::transport::Server::builder()
        .add_service(
            IndustrialConnectorServer::from_arc(svc)
                .max_decoding_message_size(2 * 1024 * 1024)
                .max_encoding_message_size(8 * 1024 * 1024),
        )
        .serve_with_incoming(incoming)
        .await?;
    Ok(())
}
