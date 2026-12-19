use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use sensifai_connector_modbus::{
    ModbusConnectorService, ModbusReadTransport, ModbusTransportFailure, ModbusWorkerIdentity,
    TokioModbusTcpTransport,
};
use sensifai_connector_proto::pb::industrial_connector_server::IndustrialConnector;
use sensifai_connector_proto::pb::*;
use sensifai_connector_proto::{CONTRACT_VERSION_V1, ModbusEndpointMode, ModbusTcpConfig};
use sensifai_domain::{SourceId, TenantId};
use sensifai_modbus_map::ModbusDeviceMap;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_modbus::ExceptionCode;
use tonic::{Code, Request};

struct MockTransport {
    holding: BTreeMap<u16, u16>,
    input: BTreeMap<u16, u16>,
    coils: BTreeMap<u16, bool>,
    discrete: BTreeMap<u16, bool>,
    malformed_len: AtomicBool,
    fail_comm: AtomicBool,
    illegal_addr: AtomicBool,
    calls: AtomicUsize,
}

impl MockTransport {
    fn deterministic() -> Self {
        let [b0, b1, b2, b3] = 123.456_f32.to_be_bytes();
        let mut holding = BTreeMap::new();
        holding.insert(0, u16::from_be_bytes([b0, b1]));
        holding.insert(1, u16::from_be_bytes([b2, b3]));
        holding.insert(2, u16::from_be_bytes([b2, b3]));
        holding.insert(3, u16::from_be_bytes([b0, b1]));
        holding.insert(4, u16::from_be_bytes([b1, b0]));
        holding.insert(5, u16::from_be_bytes([b3, b2]));
        holding.insert(6, u16::from_be_bytes([b3, b2]));
        holding.insert(7, u16::from_be_bytes([b1, b0]));
        let [i0, i1, i2, i3] = (-42_i32).to_be_bytes();
        holding.insert(8, u16::from_be_bytes([i0, i1]));
        holding.insert(9, u16::from_be_bytes([i2, i3]));
        holding.insert(10, 0x1234);
        holding.insert(11, 0x5678);
        holding.insert(12, 2500);

        let mut input = BTreeMap::new();
        input.insert(0, 1000);
        let mut coils = BTreeMap::new();
        coils.insert(0, true);
        let mut discrete = BTreeMap::new();
        discrete.insert(1, false);

        Self {
            holding,
            input,
            coils,
            discrete,
            malformed_len: AtomicBool::new(false),
            fail_comm: AtomicBool::new(false),
            illegal_addr: AtomicBool::new(false),
            calls: AtomicUsize::new(0),
        }
    }
}

#[async_trait]
impl ModbusReadTransport for MockTransport {
    async fn read_coils(&self, addr: u16, count: u16) -> Result<Vec<bool>, ModbusTransportFailure> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        if self.fail_comm.load(Ordering::Relaxed) {
            return Err(ModbusTransportFailure::Comm("simulated link drop".into()));
        }
        Ok((0..count)
            .map(|i| self.coils.get(&(addr + i)).copied().unwrap_or(false))
            .collect())
    }

    async fn read_discrete_inputs(
        &self,
        addr: u16,
        count: u16,
    ) -> Result<Vec<bool>, ModbusTransportFailure> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        if self.fail_comm.load(Ordering::Relaxed) {
            return Err(ModbusTransportFailure::Comm("simulated link drop".into()));
        }
        Ok((0..count)
            .map(|i| self.discrete.get(&(addr + i)).copied().unwrap_or(false))
            .collect())
    }

    async fn read_holding_registers(
        &self,
        addr: u16,
        count: u16,
    ) -> Result<Vec<u16>, ModbusTransportFailure> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        if self.fail_comm.load(Ordering::Relaxed) {
            return Err(ModbusTransportFailure::Comm("simulated link drop".into()));
        }
        if self.illegal_addr.load(Ordering::Relaxed) {
            return Err(ModbusTransportFailure::Exception(
                ExceptionCode::IllegalDataAddress,
            ));
        }
        if self.malformed_len.load(Ordering::Relaxed) {
            return Ok(vec![0xDEAD]);
        }
        Ok((0..count)
            .map(|i| self.holding.get(&(addr + i)).copied().unwrap_or(0))
            .collect())
    }

    async fn read_input_registers(
        &self,
        addr: u16,
        count: u16,
    ) -> Result<Vec<u16>, ModbusTransportFailure> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        if self.fail_comm.load(Ordering::Relaxed) {
            return Err(ModbusTransportFailure::Comm("simulated link drop".into()));
        }
        Ok((0..count)
            .map(|i| self.input.get(&(addr + i)).copied().unwrap_or(0))
            .collect())
    }

    fn reconnect_count(&self) -> u64 {
        1
    }

    fn is_healthy(&self) -> bool {
        !self.fail_comm.load(Ordering::Relaxed)
    }
}

fn load_sil_map() -> Arc<ModbusDeviceMap> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../connectors/modbus/maps/sil-reference-profile.yaml");
    Arc::new(ModbusDeviceMap::from_yaml_file(&path).unwrap())
}

fn build_service(transport: Arc<dyn ModbusReadTransport>) -> ModbusConnectorService {
    ModbusConnectorService::new(
        ModbusWorkerIdentity {
            connector_id: "sensifai-modbus-tcp".into(),
            connector_version: "0.1.0".into(),
            self_sha256: "deadbeef".into(),
            tenant_id: TenantId::new("tenant-a").unwrap(),
            source_id: SourceId::new("sil-modbus").unwrap(),
        },
        ModbusTcpConfig {
            source_id: "sil-modbus".into(),
            host: "127.0.0.1".into(),
            port: 15020,
            unit_id: 1,
            endpoint_mode: ModbusEndpointMode::TcpPlaintext,
            request_timeout_ms: 1_500,
            min_poll_interval_ms: 100,
            max_registers_per_pdu: 125,
            max_coils_per_pdu: 2_000,
            max_register_coalesce_gap: 8,
            register_map_path: None,
        },
        load_sil_map(),
        transport,
    )
    .unwrap()
}

#[tokio::test]
async fn modbus_service_enforces_ro_handshake_coalesced_reads_and_fault_isolation() {
    let transport = Arc::new(MockTransport::deterministic());
    let svc = build_service(transport.clone());

    // 1. Handshake enforces v1 contract and hardcoded write lock = false
    let hs = svc
        .handshake(Request::new(HandshakeRequest {
            gateway_version: "0.1.0-alpha.1".into(),
            require_read_only: true,
            expected_contract_version: CONTRACT_VERSION_V1.into(),
        }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(hs.protocol_family, "modbus");
    assert_eq!(hs.spdx_license, "Apache-2.0");
    assert!(!hs.capabilities.unwrap().supports_controlled_write);

    // 2. Coalesced ReadBatch reads all 10 SIL profile points in just 4 PDUs
    let batch = svc
        .read_batch(Request::new(ReadBatchRequest {
            source_id: "sil-modbus".into(),
            point_ids: vec![
                "float_abcd_degC".into(),
                "float_cdab_degC".into(),
                "float_badc_degC".into(),
                "float_dcba_degC".into(),
                "signed_i32_bar".into(),
                "unsigned_u32_raw".into(),
                "scaled_u16_degC".into(),
                "input_reg_0".into(),
                "coil_pump_run_0".into(),
                "discrete_interlock_1".into(),
            ],
        }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(batch.points.len(), 10);
    assert_eq!(
        transport.calls.load(Ordering::Relaxed),
        4,
        "expected 10 points coalesced into 4 Modbus PDUs"
    );

    assert!(matches!(
        batch.points[0].value,
        Some(data_point::Value::Float64Val(v)) if (v - f64::from(123.456_f32)).abs() < 1e-6
    ));
    assert!(matches!(
        batch.points[3].value,
        Some(data_point::Value::Float64Val(v)) if (v - f64::from(123.456_f32)).abs() < 1e-6
    ));
    assert_eq!(
        batch.points[4].value,
        Some(data_point::Value::Int64Val(-42))
    );
    assert_eq!(
        batch.points[5].value,
        Some(data_point::Value::Int64Val(0x1234_5678))
    );
    assert_eq!(
        batch.points[6].value,
        Some(data_point::Value::Float64Val(250.0))
    );
    assert_eq!(
        batch.points[7].value,
        Some(data_point::Value::Int64Val(1000))
    );
    assert_eq!(
        batch.points[8].value,
        Some(data_point::Value::BoolVal(true))
    );
    assert_eq!(
        batch.points[9].value,
        Some(data_point::Value::BoolVal(false))
    );

    // 3. Malformed response length -> BadData + value=None (never panics or coerces)
    transport.malformed_len.store(true, Ordering::Relaxed);
    let malformed = svc
        .read_batch(Request::new(ReadBatchRequest {
            source_id: "sil-modbus".into(),
            point_ids: vec!["float_abcd_degC".into()],
        }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        malformed.points[0].quality.as_ref().unwrap().status,
        data_quality::Status::BadData as i32
    );
    assert!(malformed.points[0].value.is_none());
    transport.malformed_len.store(false, Ordering::Relaxed);

    // 4. IllegalDataAddress exception -> BadConfig + value=None
    transport.illegal_addr.store(true, Ordering::Relaxed);
    let bad_cfg = svc
        .read_batch(Request::new(ReadBatchRequest {
            source_id: "sil-modbus".into(),
            point_ids: vec!["float_abcd_degC".into()],
        }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        bad_cfg.points[0].quality.as_ref().unwrap().status,
        data_quality::Status::BadConfig as i32
    );
    assert!(bad_cfg.points[0].value.is_none());
    transport.illegal_addr.store(false, Ordering::Relaxed);

    // 5. Transport failure -> BadComm + None and HealthCheck DEGRADED
    transport.fail_comm.store(true, Ordering::Relaxed);
    let bad_comm = svc
        .read_batch(Request::new(ReadBatchRequest {
            source_id: "sil-modbus".into(),
            point_ids: vec!["float_abcd_degC".into()],
        }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        bad_comm.points[0].quality.as_ref().unwrap().status,
        data_quality::Status::BadComm as i32
    );
    assert!(bad_comm.points[0].value.is_none());
    let hc = svc
        .health_check(Request::new(HealthCheckRequest {}))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        hc.status,
        health_check_response::ServingStatus::Degraded as i32
    );

    // 6. Unknown point & native history/alarm RPCs fail closed
    let unknown_err = svc
        .read_batch(Request::new(ReadBatchRequest {
            source_id: "sil-modbus".into(),
            point_ids: vec!["unmapped_register".into()],
        }))
        .await
        .unwrap_err();
    assert_eq!(unknown_err.code(), Code::InvalidArgument);
    assert_eq!(
        svc.query_history(Request::new(HistoryQueryRequest::default()))
            .await
            .unwrap_err()
            .code(),
        Code::Unimplemented
    );
    assert_eq!(
        svc.query_alarms(Request::new(AlarmQueryRequest::default()))
            .await
            .unwrap_err()
            .code(),
        Code::Unimplemented
    );
}

#[tokio::test]
async fn real_tokio_modbus_tcp_transport_reads_loopback_server_cleanly() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut hdr = [0u8; 6];
            while sock.read_exact(&mut hdr).await.is_ok() {
                let tid_hi = hdr[0];
                let tid_lo = hdr[1];
                let msg_len = usize::from(u16::from_be_bytes([hdr[4], hdr[5]]));
                if !(2..=260).contains(&msg_len) {
                    break;
                }
                let mut body = vec![0u8; msg_len];
                if sock.read_exact(&mut body).await.is_err() {
                    break;
                }
                let unit = body[0];
                let fc = body[1];
                if fc == 0x03 {
                    let [b0, b1, b2, b3] = 123.456_f32.to_be_bytes();
                    let resp = [
                        tid_hi, tid_lo, 0x00, 0x00, 0x00, 0x07, unit, 0x03, 0x04, b0, b1, b2, b3,
                    ];
                    if sock.write_all(&resp).await.is_err() {
                        break;
                    }
                } else {
                    let resp = [
                        tid_hi,
                        tid_lo,
                        0x00,
                        0x00,
                        0x00,
                        0x03,
                        unit,
                        fc | 0x80,
                        0x01,
                    ];
                    if sock.write_all(&resp).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    let transport = Arc::new(TokioModbusTcpTransport::new(
        addr,
        1,
        Duration::from_millis(500),
    ));
    let svc = build_service(transport.clone());

    let diag = svc
        .diagnose_connection(Request::new(DiagnoseRequest {
            source_id: "sil-modbus".into(),
        }))
        .await
        .unwrap()
        .into_inner();
    assert!(diag.ok, "diagnose failed: {}", diag.detail);

    let batch = svc
        .read_batch(Request::new(ReadBatchRequest {
            source_id: "sil-modbus".into(),
            point_ids: vec!["float_abcd_degC".into()],
        }))
        .await
        .unwrap()
        .into_inner();
    assert!(matches!(
        batch.points[0].value,
        Some(data_point::Value::Float64Val(v)) if (v - f64::from(123.456_f32)).abs() < 1e-6
    ));
    assert_eq!(transport.reconnect_count(), 1);

    server_task.abort();
}

struct TempPkiFixture {
    _dir: tempfile::TempDir,
    ca_crt: PathBuf,
    srv_crt: PathBuf,
    srv_key: PathBuf,
    rogue_srv_crt: PathBuf,
    rogue_srv_key: PathBuf,
    viewer_crt: PathBuf,
    viewer_key: PathBuf,
    operator_crt: PathBuf,
    operator_key: PathBuf,
    admin_crt: PathBuf,
    admin_key: PathBuf,
    write_crt: PathBuf,
    write_key: PathBuf,
}

fn run_openssl(args: &[&str], workdir: &std::path::Path) {
    let out = std::process::Command::new("openssl")
        .args(args)
        .current_dir(workdir)
        .output()
        .expect("openssl command should run");
    assert!(
        out.status.success(),
        "openssl {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

fn generate_mtls_fixture() -> TempPkiFixture {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();

    let ext_cnf = r#"
[v3_ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash

[v3_srv]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = IP:127.0.0.1

[v3_viewer]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = clientAuth
1.3.6.1.4.1.50316.802.1 = ASN1:UTF8String:viewer

[v3_operator]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = clientAuth
1.3.6.1.4.1.50316.802.1 = ASN1:UTF8String:operator

[v3_admin]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = clientAuth
1.3.6.1.4.1.50316.802.1 = ASN1:UTF8String:admin

[v3_write]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = clientAuth
1.3.6.1.4.1.50316.802.1 = ASN1:UTF8String:write
"#;
    let cnf_path = p.join("ext.cnf");
    std::fs::write(&cnf_path, ext_cnf).unwrap();

    // Primary trusted CA
    run_openssl(&["genrsa", "-out", "ca.key", "2048"], p);
    run_openssl(
        &[
            "req",
            "-x509",
            "-new",
            "-nodes",
            "-key",
            "ca.key",
            "-sha256",
            "-days",
            "7",
            "-subj",
            "/CN=Sensifai-SIL-CA",
            "-extensions",
            "v3_ca",
            "-config",
            "ext.cnf",
            "-out",
            "ca.crt",
        ],
        p,
    );

    let sign_leaf = |name: &str, cn: &str, ext: &str, ca_crt: &str, ca_key: &str| {
        let key = format!("{name}.key");
        let csr = format!("{name}.csr");
        let crt = format!("{name}.crt");
        let subj = format!("/CN={cn}");
        run_openssl(&["genrsa", "-out", &key, "2048"], p);
        run_openssl(
            &["req", "-new", "-key", &key, "-subj", &subj, "-out", &csr],
            p,
        );
        run_openssl(
            &[
                "x509",
                "-req",
                "-in",
                &csr,
                "-CA",
                ca_crt,
                "-CAkey",
                ca_key,
                "-CAcreateserial",
                "-out",
                &crt,
                "-days",
                "7",
                "-sha256",
                "-extfile",
                "ext.cnf",
                "-extensions",
                ext,
            ],
            p,
        );
        (p.join(crt), p.join(key))
    };

    let (srv_crt, srv_key) = sign_leaf("srv", "127.0.0.1", "v3_srv", "ca.crt", "ca.key");
    let (viewer_crt, viewer_key) = sign_leaf(
        "viewer",
        "sensifai-ro-viewer",
        "v3_viewer",
        "ca.crt",
        "ca.key",
    );
    let (operator_crt, operator_key) = sign_leaf(
        "operator",
        "plc-operator",
        "v3_operator",
        "ca.crt",
        "ca.key",
    );
    let (admin_crt, admin_key) = sign_leaf("admin", "plc-admin", "v3_admin", "ca.crt", "ca.key");
    let (write_crt, write_key) = sign_leaf("write", "plc-writer", "v3_write", "ca.crt", "ca.key");

    // Independent untrusted rogue CA + server cert
    run_openssl(&["genrsa", "-out", "rogue_ca.key", "2048"], p);
    run_openssl(
        &[
            "req",
            "-x509",
            "-new",
            "-nodes",
            "-key",
            "rogue_ca.key",
            "-sha256",
            "-days",
            "7",
            "-subj",
            "/CN=Rogue-CA",
            "-extensions",
            "v3_ca",
            "-config",
            "ext.cnf",
            "-out",
            "rogue_ca.crt",
        ],
        p,
    );
    let (rogue_srv_crt, rogue_srv_key) = sign_leaf(
        "rogue_srv",
        "127.0.0.1",
        "v3_srv",
        "rogue_ca.crt",
        "rogue_ca.key",
    );

    let ca_crt = p.join("ca.crt");
    TempPkiFixture {
        _dir: dir,
        ca_crt,
        srv_crt,
        srv_key,
        rogue_srv_crt,
        rogue_srv_key,
        viewer_crt,
        viewer_key,
        operator_crt,
        operator_key,
        admin_crt,
        admin_key,
        write_crt,
        write_key,
    }
}

#[test]
fn tls802_role_oid_and_cipher_policy_enforce_fail_closed_readonly() {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject;
    use sensifai_connector_modbus::tls802::{
        ModbusTls802ClientProfile, hardened_ring_provider, verify_client_role_oid,
    };

    let pki = generate_mtls_fixture();

    let provider = hardened_ring_provider().unwrap();
    assert!(!provider.cipher_suites.is_empty());
    for s in &provider.cipher_suites {
        let name = format!("{:?}", s.suite()).to_ascii_uppercase();
        assert!(!name.contains("NULL") && !name.contains("ANON") && !name.contains("RC4"));
    }

    let viewer_der =
        CertificateDer::from_pem_slice(&std::fs::read(&pki.viewer_crt).unwrap()).unwrap();
    assert_eq!(
        verify_client_role_oid(viewer_der.as_ref(), true)
            .unwrap()
            .as_deref(),
        Some("viewer")
    );

    for (label, path) in [
        ("operator", &pki.operator_crt),
        ("admin", &pki.admin_crt),
        ("write", &pki.write_crt),
    ] {
        let der = CertificateDer::from_pem_slice(&std::fs::read(path).unwrap()).unwrap();
        let err = verify_client_role_oid(der.as_ref(), true).unwrap_err();
        assert!(
            err.contains(label) || err.contains("denied"),
            "unexpected err: {err}"
        );

        let prof_err = ModbusTls802ClientProfile::from_pem_files(
            &pki.ca_crt,
            path,
            match label {
                "operator" => &pki.operator_key,
                "admin" => &pki.admin_key,
                _ => &pki.write_key,
            },
            Some("127.0.0.1"),
            "127.0.0.1",
            true,
        )
        .err()
        .expect("write role cert must fail closed at startup");
        assert!(prof_err.contains("denied"), "unexpected err: {prof_err}");
    }

    assert!(verify_client_role_oid(&[0x30, 0x05, 0x00], true).is_err());
    assert!(verify_client_role_oid(viewer_der.as_ref(), false).is_err());
}

async fn spawn_tls802_mock_server(
    ca_crt_path: &std::path::Path,
    srv_crt_path: &std::path::Path,
    srv_key_path: &std::path::Path,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    use rustls::RootCertStore;
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use rustls::server::WebPkiClientVerifier;
    use sensifai_connector_modbus::tls802::hardened_ring_provider;
    use tokio_rustls::TlsAcceptor;

    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(&std::fs::read(ca_crt_path).unwrap()).unwrap())
        .unwrap();
    let client_verifier = WebPkiClientVerifier::builder(Arc::new(roots))
        .build()
        .unwrap();

    let srv_cert = CertificateDer::from_pem_slice(&std::fs::read(srv_crt_path).unwrap()).unwrap();
    let srv_key = PrivateKeyDer::from_pem_slice(&std::fs::read(srv_key_path).unwrap()).unwrap();

    let cfg =
        rustls::ServerConfig::builder_with_provider(Arc::new(hardened_ring_provider().unwrap()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(client_verifier)
            .with_single_cert(vec![srv_cert], srv_key)
            .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        while let Ok((tcp_sock, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls_sock) = acceptor.accept(tcp_sock).await else {
                    return;
                };
                let mut hdr = [0u8; 6];
                while tls_sock.read_exact(&mut hdr).await.is_ok() {
                    let msg_len = usize::from(u16::from_be_bytes([hdr[4], hdr[5]]));
                    if !(2..=260).contains(&msg_len) {
                        break;
                    }
                    let mut body = vec![0u8; msg_len];
                    if tls_sock.read_exact(&mut body).await.is_err() {
                        break;
                    }
                    let unit = body[0];
                    let fc = body[1];
                    let mut pdu_rsp = Vec::new();
                    if fc == 0x03 {
                        let [b0, b1, b2, b3] = 123.456_f32.to_be_bytes();
                        pdu_rsp.extend_from_slice(&[0x03, 0x04, b0, b1, b2, b3]);
                    } else if fc == 0x2B && body.get(2) == Some(&0x0E) {
                        // MEI 0x2B/0x0E with untrusted bidi U+202E injected inside vendor name
                        let vendor = "Sensifai\u{202E}Drive".as_bytes();
                        let prod = b"PLC-802";
                        let rev = b"1.0";
                        pdu_rsp.extend_from_slice(&[0x2B, 0x0E, 0x01, 0x01, 0x00, 0x00, 0x03]);
                        pdu_rsp.push(0x00);
                        pdu_rsp.push(vendor.len() as u8);
                        pdu_rsp.extend_from_slice(vendor);
                        pdu_rsp.push(0x01);
                        pdu_rsp.push(prod.len() as u8);
                        pdu_rsp.extend_from_slice(prod);
                        pdu_rsp.push(0x02);
                        pdu_rsp.push(rev.len() as u8);
                        pdu_rsp.extend_from_slice(rev);
                    } else {
                        pdu_rsp.extend_from_slice(&[fc | 0x80, 0x01]);
                    }
                    let mbap_len = (1 + pdu_rsp.len()) as u16;
                    let mut frame = Vec::with_capacity(7 + pdu_rsp.len());
                    frame.extend_from_slice(&[
                        hdr[0],
                        hdr[1],
                        0x00,
                        0x00,
                        (mbap_len >> 8) as u8,
                        mbap_len as u8,
                        unit,
                    ]);
                    frame.extend_from_slice(&pdu_rsp);
                    if tls_sock.write_all(&frame).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (addr, handle)
}

#[tokio::test]
async fn real_modbus_tls802_mtls_loopback_allows_viewer_and_rejects_untrusted_server() {
    use sensifai_connector_modbus::tls802::ModbusTls802ClientProfile;

    let pki = generate_mtls_fixture();
    let (addr, server_handle) =
        spawn_tls802_mock_server(&pki.ca_crt, &pki.srv_crt, &pki.srv_key).await;

    let profile = ModbusTls802ClientProfile::from_pem_files(
        &pki.ca_crt,
        &pki.viewer_crt,
        &pki.viewer_key,
        Some("127.0.0.1"),
        "127.0.0.1",
        true,
    )
    .unwrap();
    assert_eq!(profile.detected_role.as_deref(), Some("viewer"));

    let config = ModbusTcpConfig {
        source_id: "sil-modbus".into(),
        host: "127.0.0.1".into(),
        port: addr.port(),
        unit_id: 1,
        endpoint_mode: ModbusEndpointMode::Tls802 {
            server_ca_pem_path: pki.ca_crt.display().to_string(),
            client_cert_pem_path: pki.viewer_crt.display().to_string(),
            client_key_pem_path: pki.viewer_key.display().to_string(),
            expected_server_san: Some("127.0.0.1".into()),
            reject_write_role_oids: true,
        },
        request_timeout_ms: 1_500,
        min_poll_interval_ms: 100,
        max_registers_per_pdu: 125,
        max_coils_per_pdu: 2_000,
        max_register_coalesce_gap: 8,
        register_map_path: None,
    };
    let transport = Arc::new(TokioModbusTcpTransport::new_tls802(
        addr,
        1,
        Duration::from_millis(1_500),
        profile.clone(),
    ));
    let svc = ModbusConnectorService::new(
        ModbusWorkerIdentity {
            connector_id: "sensifai-modbus-tcp".into(),
            connector_version: "0.1.0".into(),
            self_sha256: "deadbeef".into(),
            tenant_id: TenantId::new("tenant-a").unwrap(),
            source_id: SourceId::new("sil-modbus").unwrap(),
        },
        config,
        load_sil_map(),
        transport,
    )
    .unwrap();

    let hs = svc
        .handshake(Request::new(HandshakeRequest {
            gateway_version: "0.1.0-alpha.1".into(),
            require_read_only: true,
            expected_contract_version: CONTRACT_VERSION_V1.into(),
        }))
        .await
        .unwrap()
        .into_inner();
    let caps = hs.capabilities.unwrap();
    assert!(caps.supports_tls);
    assert!(!caps.supports_controlled_write);

    let diag = svc
        .diagnose_connection(Request::new(DiagnoseRequest {
            source_id: "sil-modbus".into(),
        }))
        .await
        .unwrap()
        .into_inner();
    assert!(diag.ok, "TLS-802 diagnose failed: {}", diag.detail);
    assert!(
        diag.detail.contains("PLC-802"),
        "expected 0x2B/0x0E info in `{}`",
        diag.detail
    );
    assert!(
        !diag.detail.contains('\u{202E}'),
        "raw U+202E bidi char leaked in `{}`",
        diag.detail
    );

    let batch = svc
        .read_batch(Request::new(ReadBatchRequest {
            source_id: "sil-modbus".into(),
            point_ids: vec!["float_abcd_degC".into()],
        }))
        .await
        .unwrap()
        .into_inner();
    assert!(matches!(
        batch.points[0].value,
        Some(data_point::Value::Float64Val(v)) if (v - f64::from(123.456_f32)).abs() < 1e-6
    ));
    server_handle.abort();

    // Untrusted rogue server certificate must fail closed at TLS verification
    let (rogue_addr, rogue_handle) =
        spawn_tls802_mock_server(&pki.ca_crt, &pki.rogue_srv_crt, &pki.rogue_srv_key).await;
    let rogue_transport = Arc::new(TokioModbusTcpTransport::new_tls802(
        rogue_addr,
        1,
        Duration::from_millis(1_500),
        profile,
    ));
    let rogue_svc = build_service(rogue_transport);
    let rogue_diag = rogue_svc
        .diagnose_connection(Request::new(DiagnoseRequest {
            source_id: "sil-modbus".into(),
        }))
        .await
        .unwrap()
        .into_inner();
    assert!(
        !rogue_diag.ok,
        "untrusted TLS-802 server unexpectedly succeeded"
    );
    assert!(rogue_diag.detail.contains("mTLS") || rogue_diag.detail.contains("handshake"));
    rogue_handle.abort();
}
