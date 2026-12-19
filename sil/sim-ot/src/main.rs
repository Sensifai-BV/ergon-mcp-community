use std::{
    net::SocketAddr,
    path::PathBuf,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use clap::Parser;
use opcua::{
    crypto::SecurityPolicy,
    server::{
        ANONYMOUS_USER_TOKEN_ID, Limits, ServerBuilder,
        address_space::{AddressSpace, VariableBuilder},
        diagnostics::NamespaceMetadata,
        node_manager::{
            ServerContext,
            memory::{InMemoryNodeManager, InMemoryNodeManagerBuilder, InMemoryNodeManagerImpl},
        },
    },
    types::{
        DataTypeId, DataValue, DateTime, MessageSecurityMode, NodeId, StatusCode, Variant,
    },
};
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_modbus::{
    ExceptionCode, Request, Response,
    server::{
        Service,
        tcp::{Server as ModbusTcpServer, accept_tcp_connection},
    },
};

#[derive(Parser, Debug)]
struct Args {
    #[arg(long, default_value = "0.0.0.0")]
    opcua_host: String,
    #[arg(long, default_value_t = 14840)]
    opcua_port: u16,
    #[arg(long, default_value_t = 14841)]
    rogue_opcua_port: u16,
    #[arg(long, default_value = "0.0.0.0:15020")]
    modbus_addr: SocketAddr,
    #[arg(long, default_value = "0.0.0.0:19100")]
    control_addr: SocketAddr,
    #[arg(long, default_value = "/var/lib/sensifai-sil/pki")]
    pki_dir: PathBuf,
    #[arg(long, default_value_t = 500)]
    tag_count: u32,
    #[arg(long, default_value_t = 250)]
    update_ms: u64,
    #[arg(long, default_value_t = 100)]
    update_batch: u32,
}

#[derive(Default)]
struct SimMetrics {
    opcua_updates: AtomicU64,
    opcua_writes_executed: AtomicU64,
    modbus_reads: AtomicU64,
    modbus_write_attempts: AtomicU64,
    modbus_writes_executed: AtomicU64,
    malformed_injected: AtomicU64,
    disconnects_injected: AtomicU64,
    latency_ms: AtomicU64,
    disconnect_every_n: AtomicU64,
    malformed_mode: AtomicBool,
}

#[derive(Serialize)]
struct AuditSnapshot {
    opcua_updates: u64,
    opcua_writes_executed: u64,
    modbus_reads: u64,
    modbus_write_attempts: u64,
    modbus_writes_executed: u64,
    malformed_injected: u64,
    disconnects_injected: u64,
    latency_ms: u64,
    disconnect_every_n: u64,
    malformed_mode: bool,
}

struct SimNodeManagerImpl {
    ns_idx: u16,
    ns_uri: String,
    tag_count: u32,
}

#[async_trait]
impl InMemoryNodeManagerImpl for SimNodeManagerImpl {
    async fn init(&self, address_space: &mut AddressSpace, _context: ServerContext) {
        let folder_id = NodeId::new(self.ns_idx, "SimTags");
        address_space.add_folder(
            &folder_id,
            "SimTags",
            "SimTags",
            &NodeId::objects_folder_id(),
        );

        let mut vars = Vec::with_capacity(self.tag_count as usize);
        for i in 0..self.tag_count {
            let id = NodeId::new(self.ns_idx, 1000 + i);
            let name = format!("Tag_{i:05}");
            // Deliberately read-only (writable() NOT invoked) for v1.x SIL safety.
            let var = VariableBuilder::new(&id, name.as_str(), name.as_str())
                .data_type(DataTypeId::Double)
                .value((i as f64) * 0.1)
                .build();
            vars.push(var);
        }
        address_space.add_variables(vars, &folder_id);
    }

    fn name(&self) -> &str {
        "sil-sim"
    }

    fn namespaces(&self) -> Vec<NamespaceMetadata> {
        vec![NamespaceMetadata {
            namespace_uri: self.ns_uri.clone(),
            namespace_index: self.ns_idx,
            ..Default::default()
        }]
    }
}

type SimNodeManager = InMemoryNodeManager<SimNodeManagerImpl>;

#[derive(Clone)]
struct SilModbusService {
    holding: Arc<[u16; 64]>,
    input: Arc<[u16; 32]>,
    coils: Arc<[bool; 32]>,
    metrics: Arc<SimMetrics>,
}

impl SilModbusService {
    fn new(metrics: Arc<SimMetrics>) -> Self {
        let mut holding = [0u16; 64];
        // Deterministic 123.456f32 (0x42F6E979) ABCD / CDAB / BADC / DCBA registers 0..8
        let [b0, b1, b2, b3] = 123.456_f32.to_be_bytes();
        holding[0] = u16::from_be_bytes([b0, b1]);
        holding[1] = u16::from_be_bytes([b2, b3]);
        holding[2] = u16::from_be_bytes([b2, b3]);
        holding[3] = u16::from_be_bytes([b0, b1]);
        holding[4] = u16::from_be_bytes([b1, b0]);
        holding[5] = u16::from_be_bytes([b3, b2]);
        holding[6] = u16::from_be_bytes([b3, b2]);
        holding[7] = u16::from_be_bytes([b1, b0]);
        // Signed 32-bit int (-42) ABCD -> registers 8..10
        let [i0, i1, i2, i3] = (-42_i32).to_be_bytes();
        holding[8] = u16::from_be_bytes([i0, i1]);
        holding[9] = u16::from_be_bytes([i2, i3]);
        // Unsigned 32-bit int (0x12345678) ABCD -> registers 10..12
        holding[10] = 0x1234;
        holding[11] = 0x5678;
        // Scaled uint16 (2500 -> 250.0 @ 0.1) -> register 12
        holding[12] = 2500;
        for (idx, slot) in holding.iter_mut().enumerate().skip(13) {
            *slot = (idx as u16) * 10;
        }

        let mut input = [0u16; 32];
        for (idx, slot) in input.iter_mut().enumerate() {
            *slot = 1000 + idx as u16;
        }
        let mut coils = [false; 32];
        for (idx, slot) in coils.iter_mut().enumerate() {
            *slot = idx % 2 == 0;
        }
        Self {
            holding: Arc::new(holding),
            input: Arc::new(input),
            coils: Arc::new(coils),
            metrics,
        }
    }
}

impl Service for SilModbusService {
    type Request = Request<'static>;
    type Response = Response;
    type Exception = ExceptionCode;
    type Future =
        Pin<Box<dyn std::future::Future<Output = Result<Self::Response, Self::Exception>> + Send>>;

    fn call(&self, req: Self::Request) -> Self::Future {
        let holding = Arc::clone(&self.holding);
        let input = Arc::clone(&self.input);
        let coils = Arc::clone(&self.coils);
        let metrics = Arc::clone(&self.metrics);

        Box::pin(async move {
            let lat = metrics.latency_ms.load(Ordering::Relaxed);
            if lat > 0 {
                tokio::time::sleep(Duration::from_millis(lat)).await;
            }
            if metrics.malformed_mode.load(Ordering::Relaxed) {
                metrics.malformed_injected.fetch_add(1, Ordering::Relaxed);
                // Return mismatched length / exception to test connector malformed PDU defense
                return Ok(Response::ReadHoldingRegisters(vec![0xDEAD]));
            }
            match req {
                Request::ReadHoldingRegisters(addr, cnt) => {
                    metrics.modbus_reads.fetch_add(1, Ordering::Relaxed);
                    let start = addr as usize;
                    let end = start.saturating_add(cnt as usize);
                    if cnt == 0 || end > holding.len() {
                        Err(ExceptionCode::IllegalDataAddress)
                    } else {
                        Ok(Response::ReadHoldingRegisters(holding[start..end].to_vec()))
                    }
                }
                Request::ReadInputRegisters(addr, cnt) => {
                    metrics.modbus_reads.fetch_add(1, Ordering::Relaxed);
                    let start = addr as usize;
                    let end = start.saturating_add(cnt as usize);
                    if cnt == 0 || end > input.len() {
                        Err(ExceptionCode::IllegalDataAddress)
                    } else {
                        Ok(Response::ReadInputRegisters(input[start..end].to_vec()))
                    }
                }
                Request::ReadCoils(addr, cnt) => {
                    metrics.modbus_reads.fetch_add(1, Ordering::Relaxed);
                    let start = addr as usize;
                    let end = start.saturating_add(cnt as usize);
                    if cnt == 0 || end > coils.len() {
                        Err(ExceptionCode::IllegalDataAddress)
                    } else {
                        Ok(Response::ReadCoils(coils[start..end].to_vec()))
                    }
                }
                Request::ReadDiscreteInputs(addr, cnt) => {
                    metrics.modbus_reads.fetch_add(1, Ordering::Relaxed);
                    let start = addr as usize;
                    let end = start.saturating_add(cnt as usize);
                    if cnt == 0 || end > coils.len() {
                        Err(ExceptionCode::IllegalDataAddress)
                    } else {
                        Ok(Response::ReadDiscreteInputs(coils[start..end].to_vec()))
                    }
                }
                other => {
                    metrics.modbus_write_attempts.fetch_add(1, Ordering::Relaxed);
                    eprintln!("SIL_AUDIT_WRITE_BLOCKED modbus_req={other:?}");
                    Err(ExceptionCode::IllegalFunction)
                }
            }
        })
    }
}

struct OpcUaInstanceCfg {
    host: String,
    port: u16,
    pki_dir: PathBuf,
    tag_count: u32,
    update_ms: u64,
    update_batch: u32,
    app_uri: String,
    track_updates: bool,
}

fn spawn_opcua_instance(
    cfg: OpcUaInstanceCfg,
    metrics: Arc<SimMetrics>,
) -> Result<(), Box<dyn std::error::Error>> {
    let host = cfg.host;
    let port = cfg.port;
    let pki_dir = cfg.pki_dir;
    let tag_count = cfg.tag_count;
    let update_ms = cfg.update_ms;
    let update_batch = cfg.update_batch;
    let app_uri = cfg.app_uri;
    let track_updates = cfg.track_updates;
    std::fs::create_dir_all(&pki_dir)?;
    let ns_uri = "urn:sensifai:sim".to_string();
    let mut limits = Limits::default();
    limits.subscriptions.max_monitored_items_per_sub = 20_000;
    limits.subscriptions.max_notifications_per_publish = 20_000;
    limits.subscriptions.max_queued_notifications = 100_000;
    limits.operational.max_nodes_per_read = 20_000;
    limits.operational.max_monitored_items_per_call = 5_000;
    limits.max_array_length = 25_000;

    let ns_uri_clone = ns_uri.clone();
    let (server, handle) = ServerBuilder::new()
        .application_name("Sensifai SIL-OT")
        .application_uri(&app_uri)
        .create_sample_keypair(true)
        .pki_dir(&pki_dir)
        .trust_client_certs(true)
        .check_cert_time(false)
        .host(&host)
        .port(port)
        .discovery_urls(vec![format!("opc.tcp://{host}:{port}/")])
        .limits(limits)
        .add_endpoint(
            "secure",
            (
                "/",
                SecurityPolicy::Basic256Sha256,
                MessageSecurityMode::SignAndEncrypt,
                &[ANONYMOUS_USER_TOKEN_ID][..],
            ),
        )
        .default_endpoint("secure")
        .with_node_manager(InMemoryNodeManagerBuilder::new(
            move |context: ServerContext, address_space: &mut AddressSpace| {
                let mut tt = context.type_tree.write();
                let ns_idx = tt.namespaces_mut().add_namespace(&ns_uri_clone);
                address_space.add_namespace(&ns_uri_clone, ns_idx);
                SimNodeManagerImpl {
                    ns_idx,
                    ns_uri: ns_uri_clone,
                    tag_count,
                }
            },
        ))
        .build()
        .map_err(|e| format!("OPC UA ServerBuilder failed on {port}: {e}"))?;

    let ns_idx = handle.get_namespace_index(&ns_uri).unwrap_or(2);
    let nm = handle
        .node_managers()
        .get_of_type::<SimNodeManager>()
        .ok_or("Missing SimNodeManager")?;

    let update_handle = handle.clone();
    tokio::spawn(async move {
        let tick = AtomicU64::new(1);
        let mut cursor = 0u32;
        let mut interval = tokio::time::interval(Duration::from_millis(update_ms.max(20)));
        loop {
            interval.tick().await;
            if update_handle.token().is_cancelled() {
                break;
            }
            let seq = tick.fetch_add(1, Ordering::Relaxed);
            if track_updates {
                metrics.opcua_updates.fetch_add(1, Ordering::Relaxed);
            }
            let now = DateTime::now();
            let updates: Vec<(NodeId, DataValue)> = (0..update_batch.min(tag_count))
                .map(|off| {
                    let idx = (cursor + off) % tag_count;
                    let val = (idx as f64) * 0.1 + (seq as f64) * 0.01;
                    let dv = DataValue {
                        value: Some(Variant::Double(val)),
                        status: Some(StatusCode::Good),
                        source_timestamp: Some(now),
                        source_picoseconds: None,
                        server_timestamp: Some(now),
                        server_picoseconds: None,
                    };
                    (NodeId::new(ns_idx, 1000 + idx), dv)
                })
                .collect();
            cursor = (cursor + update_batch) % tag_count;
            let iter = updates.iter().map(|(id, dv)| (id, None, dv.clone()));
            let _ = nm.set_values(update_handle.subscriptions(), iter);
        }
    });

    tokio::spawn(async move {
        if let Ok(listener) = TcpListener::bind((host.as_str(), port)).await {
            let _ = server.run_with(listener).await;
        }
    });
    Ok(())
}

async fn run_control_server(addr: SocketAddr, metrics: Arc<SimMetrics>, trusted_cert_path: PathBuf) {
    let Ok(listener) = TcpListener::bind(addr).await else {
        eprintln!("Failed to bind SIL control server on {addr}");
        return;
    };
    while let Ok((mut stream, _)) = listener.accept().await {
        let m = Arc::clone(&metrics);
        let cert_path = trusted_cert_path.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let Ok(n) = stream.read(&mut buf).await else { return };
            let req = String::from_utf8_lossy(&buf[..n]);
            let first_line = req.lines().next().unwrap_or("");
            if first_line.starts_with("GET /trusted-cert.der ") {
                if let Ok(bytes) = std::fs::read(&cert_path) {
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        bytes.len()
                    );
                    let _ = stream.write_all(hdr.as_bytes()).await;
                    let _ = stream.write_all(&bytes).await;
                } else {
                    let _ = stream
                        .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                }
                return;
            }
            if first_line.contains(" /fault?")
                && let Some(q) = first_line
                    .split('?')
                    .nth(1)
                    .and_then(|s| s.split_whitespace().next())
            {
                for kv in q.split('&') {
                    if let Some((k, v)) = kv.split_once('=') {
                        match k {
                            "latency_ms" => {
                                if let Ok(val) = v.parse::<u64>() {
                                    m.latency_ms.store(val, Ordering::Relaxed);
                                }
                            }
                            "disconnect_every" => {
                                if let Ok(val) = v.parse::<u64>() {
                                    m.disconnect_every_n.store(val, Ordering::Relaxed);
                                }
                            }
                            "malformed" => {
                                m.malformed_mode
                                    .store(v == "1" || v == "true", Ordering::Relaxed);
                            }
                            _ => {}
                        }
                    }
                }
            }
            let snap = AuditSnapshot {
                opcua_updates: m.opcua_updates.load(Ordering::Relaxed),
                opcua_writes_executed: m.opcua_writes_executed.load(Ordering::Relaxed),
                modbus_reads: m.modbus_reads.load(Ordering::Relaxed),
                modbus_write_attempts: m.modbus_write_attempts.load(Ordering::Relaxed),
                modbus_writes_executed: m.modbus_writes_executed.load(Ordering::Relaxed),
                malformed_injected: m.malformed_injected.load(Ordering::Relaxed),
                disconnects_injected: m.disconnects_injected.load(Ordering::Relaxed),
                latency_ms: m.latency_ms.load(Ordering::Relaxed),
                disconnect_every_n: m.disconnect_every_n.load(Ordering::Relaxed),
                malformed_mode: m.malformed_mode.load(Ordering::Relaxed),
            };
            let body = serde_json::to_string(&snap).unwrap_or_else(|_| "{}".into());
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        });
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    let metrics = Arc::new(SimMetrics::default());

    // 1. Trusted primary SIL OPC UA endpoint (Basic256Sha256 SignAndEncrypt)
    spawn_opcua_instance(
        OpcUaInstanceCfg {
            host: args.opcua_host.clone(),
            port: args.opcua_port,
            pki_dir: args.pki_dir.join("trusted"),
            tag_count: args.tag_count,
            update_ms: args.update_ms,
            update_batch: args.update_batch,
            app_uri: "urn:SensifaiSilPrimaryOT".to_string(),
            track_updates: true,
        },
        Arc::clone(&metrics),
    )?;

    // 2. Rogue/untrusted-cert OPC UA endpoint for invalid-cert negative testing
    spawn_opcua_instance(
        OpcUaInstanceCfg {
            host: args.opcua_host.clone(),
            port: args.rogue_opcua_port,
            pki_dir: args.pki_dir.join("rogue"),
            tag_count: 10,
            update_ms: args.update_ms,
            update_batch: 10,
            app_uri: "urn:SensifaiSilRogueOT".to_string(),
            track_updates: false,
        },
        Arc::clone(&metrics),
    )?;

    // 3. Modbus TCP Server with fault injection and disconnect support
    let modbus_listener = TcpListener::bind(args.modbus_addr).await?;
    let modbus_bound = modbus_listener.local_addr()?;
    let modbus_svc = SilModbusService::new(Arc::clone(&metrics));
    let m_conn = Arc::clone(&metrics);
    tokio::spawn(async move {
        let req_counter = AtomicU64::new(0);
        let modbus_server = ModbusTcpServer::new(modbus_listener);
        let on_connected = move |stream, socket_addr| {
            let svc = modbus_svc.clone();
            let metrics = Arc::clone(&m_conn);
            let n = req_counter.fetch_add(1, Ordering::Relaxed);
            async move {
                let disc_every = metrics.disconnect_every_n.load(Ordering::Relaxed);
                if disc_every > 0 && n > 0 && n.is_multiple_of(disc_every) {
                    metrics.disconnects_injected.fetch_add(1, Ordering::Relaxed);
                    return Ok(None);
                }
                accept_tcp_connection(stream, socket_addr, |_| Ok(Some(svc.clone())))
            }
        };
        let _ = modbus_server.serve(&on_connected, |_| {}).await;
    });

    println!(
        "SIL_READY opcua={}:{} rogue_opcua={}:{} modbus={} control={} pki={}",
        args.opcua_host,
        args.opcua_port,
        args.opcua_host,
        args.rogue_opcua_port,
        modbus_bound,
        args.control_addr,
        args.pki_dir.display()
    );

    let trusted_cert_path = args.pki_dir.join("trusted/own/cert.der");
    tokio::select! {
        _ = run_control_server(args.control_addr, metrics, trusted_cert_path) => {}
        _ = tokio::signal::ctrl_c() => {}
    }
    Ok(())
}
