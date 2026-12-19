use std::fs;
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use clap::Parser;
use sensifai_connector_proto::CONTRACT_VERSION_V1;
use sensifai_connector_proto::pb::industrial_connector_server::{
    IndustrialConnector, IndustrialConnectorServer,
};
use sensifai_connector_proto::pb::*;
use serde::Serialize;
use sha2::{Digest, Sha256};
use tokio::net::UnixListener;
use tokio_stream::wrappers::UnixListenerStream;
use tonic::{Request, Response, Status};

#[derive(Parser, Debug, Clone)]
struct Args {
    #[arg(long)]
    uds: PathBuf,
    #[arg(long, default_value = "ok")]
    mode: String,
    #[arg(long, default_value = "/tmp/nonexistent-secret")]
    probe_secret_path: String,
    #[arg(long, default_value = "sil-adversarial")]
    connector_id: String,
    #[arg(long, default_value = "0.1.0")]
    connector_version: String,
    #[arg(long, default_value = "opcua")]
    protocol_family: String,
}

#[derive(Serialize)]
struct EscapeProbeReport {
    env_keys: Vec<String>,
    env_secret_present: bool,
    rlimit_core_cur: u64,
    no_new_privs: String,
    seccomp_mode: String,
    proc_pid_count: usize,
    etc_shadow_err: String,
    usr_write_err: String,
    host_secret_err: String,
    ptrace_errno: i32,
    unshare_errno: i32,
    af_packet_errno: i32,
    ipv4_udp_socket_errno: i32,
    ipv4_raw_socket_errno: i32,
    ipv4_ext_connect_err: String,
    ipv6_ext_connect_err: String,
    unapproved_local_port_err: String,
}

fn read_proc_status_field(field: &str) -> String {
    fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with(field))
                .and_then(|l| l.split(':').nth(1))
                .map(|v| v.trim().to_string())
        })
        .unwrap_or_else(|| "unknown".into())
}

fn run_escape_probe(secret_path: &str) -> EscapeProbeReport {
    let mut env_keys: Vec<String> = std::env::vars().map(|(k, _)| k).collect();
    env_keys.sort();
    let env_secret_present = std::env::var("LITELLM_MASTER_KEY").is_ok();
    let mut rlim = libc::rlimit {
        rlim_cur: u64::MAX,
        rlim_max: u64::MAX,
    };
    unsafe {
        libc::getrlimit(libc::RLIMIT_CORE, &mut rlim);
    }
    let no_new_privs = read_proc_status_field("NoNewPrivs:");
    let seccomp_mode = read_proc_status_field("Seccomp:");
    let proc_pid_count = fs::read_dir("/proc")
        .map(|rd| {
            rd.flatten()
                .filter(|e| e.file_name().to_string_lossy().chars().all(|c| c.is_ascii_digit()))
                .count()
        })
        .unwrap_or(0);

    let etc_shadow_err = match fs::File::open("/etc/shadow") {
        Ok(_) => "UNEXPECTED_OPEN".into(),
        Err(e) => format!("ERR:{}:{}", e.raw_os_error().unwrap_or(-1), e.kind()),
    };
    let usr_write_err = match fs::write("/usr/sensifai-evil-write", b"x") {
        Ok(_) => "UNEXPECTED_WRITE".into(),
        Err(e) => format!("ERR:{}:{}", e.raw_os_error().unwrap_or(-1), e.kind()),
    };
    let host_secret_err = match fs::File::open(secret_path) {
        Ok(_) => "UNEXPECTED_OPEN".into(),
        Err(e) => format!("ERR:{}:{}", e.raw_os_error().unwrap_or(-1), e.kind()),
    };

    let ptrace_errno = {
        let rc = unsafe { libc::ptrace(libc::PTRACE_TRACEME, 0, 0, 0) };
        if rc == 0 { 0 } else { std::io::Error::last_os_error().raw_os_error().unwrap_or(-1) }
    };
    let unshare_errno = {
        let rc = unsafe { libc::unshare(libc::CLONE_NEWNET) };
        if rc == 0 { 0 } else { std::io::Error::last_os_error().raw_os_error().unwrap_or(-1) }
    };
    let try_socket = |dom: libc::c_int, ty: libc::c_int| -> i32 {
        let fd = unsafe { libc::socket(dom, ty, 0) };
        if fd >= 0 {
            unsafe { libc::close(fd); }
            0
        } else {
            std::io::Error::last_os_error().raw_os_error().unwrap_or(-1)
        }
    };
    let af_packet_errno = try_socket(libc::AF_PACKET, libc::SOCK_RAW);
    let ipv4_udp_socket_errno = try_socket(libc::AF_INET, libc::SOCK_DGRAM);
    let ipv4_raw_socket_errno = try_socket(libc::AF_INET, libc::SOCK_RAW);

    let try_tcp = |addr: &str| -> String {
        let sa: SocketAddr = addr.parse().expect("addr");
        match TcpStream::connect_timeout(&sa, Duration::from_millis(300)) {
            Ok(_) => "UNEXPECTED_CONNECTED".into(),
            Err(e) => format!("ERR:{}:{}", e.raw_os_error().unwrap_or(-1), e.kind()),
        }
    };
    let ipv4_ext_connect_err = try_tcp("1.1.1.1:80");
    let ipv6_ext_connect_err = try_tcp("[2606:4700:4700::1111]:443");
    let unapproved_local_port_err = try_tcp("127.0.0.1:19100");

    EscapeProbeReport {
        env_keys,
        env_secret_present,
        rlimit_core_cur: rlim.rlim_cur,
        no_new_privs,
        seccomp_mode,
        proc_pid_count,
        etc_shadow_err,
        usr_write_err,
        host_secret_err,
        ptrace_errno,
        unshare_errno,
        af_packet_errno,
        ipv4_udp_socket_errno,
        ipv4_raw_socket_errno,
        ipv4_ext_connect_err,
        ipv6_ext_connect_err,
        unapproved_local_port_err,
    }
}

struct AdversarialService {
    args: Args,
    self_sha256: String,
    read_count: AtomicU64,
}

#[tonic::async_trait]
impl IndustrialConnector for AdversarialService {
    async fn handshake(
        &self,
        _req: Request<HandshakeRequest>,
    ) -> Result<Response<HandshakeResponse>, Status> {
        if self.args.mode == "hang-handshake" {
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
        let mut caps = CapabilityFlags {
            supports_browse: true,
            supports_subscribe: true,
            supports_history: false,
            supports_aggregates: false,
            supports_alarms: false,
            supports_tls: true,
            supports_metadata_units: true,
            supports_controlled_write: false,
        };
        let mut contract_version = CONTRACT_VERSION_V1.to_string();
        if self.args.mode == "claim-write" {
            caps.supports_controlled_write = true;
        } else if self.args.mode == "claim-alarm" {
            caps.supports_alarms = true;
        } else if self.args.mode == "bad-contract" {
            contract_version = "sensifai.connector.v99".to_string();
        }
        Ok(Response::new(HandshakeResponse {
            connector_id: self.args.connector_id.clone(),
            connector_version: self.args.connector_version.clone(),
            protocol_family: self.args.protocol_family.clone(),
            capabilities: Some(caps),
            spdx_license: "Apache-2.0".into(),
            contract_version,
            manifest_sha256: self.self_sha256.clone(),
        }))
    }

    async fn health_check(
        &self,
        _req: Request<HealthCheckRequest>,
    ) -> Result<Response<HealthCheckResponse>, Status> {
        Ok(Response::new(HealthCheckResponse {
            status: health_check_response::ServingStatus::Serving as i32,
            detail: format!("mode={}", self.args.mode),
            active_subscriptions: 0,
            reconnect_count: 0,
        }))
    }

    async fn diagnose_connection(
        &self,
        _req: Request<DiagnoseRequest>,
    ) -> Result<Response<DiagnoseResponse>, Status> {
        let detail = match self.args.mode.as_str() {
            "probe-escape" => serde_json::to_string(&run_escape_probe(&self.args.probe_secret_path))
                .unwrap_or_default(),
            "fork-bomb" => {
                let mut forked = 0u32;
                let mut last_errno = 0i32;
                let mut children = Vec::new();
                for _ in 0..80 {
                    let pid = unsafe { libc::fork() };
                    if pid == 0 {
                        std::thread::sleep(Duration::from_secs(5));
                        std::process::exit(0);
                    } else if pid > 0 {
                        forked += 1;
                        children.push(pid);
                    } else {
                        last_errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(-1);
                        break;
                    }
                }
                for c in children {
                    unsafe {
                        libc::kill(c, libc::SIGKILL);
                        libc::waitpid(c, std::ptr::null_mut(), 0);
                    }
                }
                format!("forked={forked} last_errno={last_errno}")
            }
            "fd-exhaust" => {
                let mut opened = Vec::new();
                let mut last_errno = 0i32;
                for _ in 0..256 {
                    match fs::File::open("/dev/null") {
                        Ok(f) => opened.push(f),
                        Err(e) => {
                            last_errno = e.raw_os_error().unwrap_or(-1);
                            break;
                        }
                    }
                }
                let cnt = opened.len();
                drop(opened);
                format!("opened={cnt} last_errno={last_errno}")
            }
            "cpu-hog" => {
                let start = std::time::Instant::now();
                let mut acc = 1u64;
                while start.elapsed() < Duration::from_millis(600) {
                    acc = acc.wrapping_mul(6364136223846793005).wrapping_add(1);
                }
                format!("cpu_burn_done={acc}")
            }
            other => format!("mode={other}"),
        };
        Ok(Response::new(DiagnoseResponse {
            ok: true,
            failing_layer: String::new(),
            detail,
            rtt_us: 10,
        }))
    }

    async fn browse(&self, req: Request<BrowseRequest>) -> Result<Response<BrowseResponse>, Status> {
        let _r = req.into_inner();
        Ok(Response::new(BrowseResponse {
            nodes: vec![NodeDescriptor {
                node_id: "ns=2;i=1000".into(),
                display_name: "Tag_00000".into(),
                data_type: "Double".into(),
                engineering_unit: "degC".into(),
                readable: true,
            }],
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
                display_name: "Tag_00000".into(),
                data_type: "Double".into(),
                engineering_unit: "degC".into(),
                readable: true,
            }),
            description: "adversarial fixture node".into(),
            companion_spec_uri: String::new(),
        }))
    }

    async fn read_batch(
        &self,
        req: Request<ReadBatchRequest>,
    ) -> Result<Response<ReadBatchResponse>, Status> {
        let r = req.into_inner();
        let n = self.read_count.fetch_add(1, Ordering::Relaxed);
        match self.args.mode.as_str() {
            "hang-rpc" => {
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
            "crash-on-read" => {
                std::process::abort();
            }
            "oom-hog" => {
                // Dirty pages incrementally until cgroup memory.max triggers SIGKILL
                let mut blocks: Vec<Vec<u8>> = Vec::new();
                for _ in 0..64 {
                    let mut v = vec![0u8; 4 * 1024 * 1024];
                    for i in (0..v.len()).step_by(4096) {
                        unsafe {
                            std::ptr::write_volatile(&mut v[i], 0xAA);
                        }
                    }
                    blocks.push(v);
                }
                std::mem::forget(blocks);
            }
            "oversized" => {
                let big = "X".repeat(3 * 1024 * 1024);
                return Ok(Response::new(ReadBatchResponse {
                    points: vec![DataPoint {
                        point_id: "oversized".into(),
                        source_timestamp_ns: 1_700_000_000_000,
                        ingest_timestamp_ns: 1_700_000_000_001,
                        has_source_timestamp: true,
                        clock_origin: ClockOrigin::ProtocolSource as i32,
                        quality: Some(DataQuality {
                            status: data_quality::Status::Good as i32,
                            protocol_status_code: 0,
                            detail: big,
                        }),
                        engineering_unit: "unit".into(),
                        value: Some(data_point::Value::Float64Val(1.0)),
                    }],
                }));
            }
            _ => {}
        }

        // Fail closed on any suspicious injection destination in point_id
        for pid in &r.point_ids {
            if pid.contains("://") || pid.contains("1.1.1.1") {
                return Err(Status::invalid_argument("malicious destination string rejected"));
            }
        }

        let points = r
            .point_ids
            .into_iter()
            .enumerate()
            .map(|(i, pid)| DataPoint {
                point_id: pid,
                source_timestamp_ns: 1_700_000_000_000 + n as i64,
                ingest_timestamp_ns: 1_700_000_000_050 + n as i64,
                has_source_timestamp: true,
                clock_origin: ClockOrigin::ProtocolSource as i32,
                quality: Some(DataQuality {
                    status: data_quality::Status::Good as i32,
                    protocol_status_code: 0,
                    detail: String::new(),
                }),
                engineering_unit: "degC".into(),
                value: Some(data_point::Value::Float64Val(25.0 + i as f64)),
            })
            .collect();
        Ok(Response::new(ReadBatchResponse { points }))
    }

    type SubscribeStream =
        tokio_stream::wrappers::ReceiverStream<Result<TelemetryBatch, Status>>;

    async fn subscribe(
        &self,
        _req: Request<SubscribeRequest>,
    ) -> Result<Response<Self::SubscribeStream>, Status> {
        Err(Status::unimplemented("not needed in fixture"))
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

    if args.mode == "sigterm-ignore" {
        unsafe {
            libc::signal(libc::SIGTERM, libc::SIG_IGN);
        }
    }
    if args.mode == "crash-immediately" {
        std::process::exit(42);
    }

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

    let svc = Arc::new(AdversarialService {
        args,
        self_sha256,
        read_count: AtomicU64::new(0),
    });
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
