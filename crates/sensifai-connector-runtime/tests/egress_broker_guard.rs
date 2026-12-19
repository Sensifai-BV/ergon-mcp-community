//! Hermetic tests for the host-side `OtEgressBroker`: read-only enforcement happens at the
//! broker (outside the connector), and the device's TCP session budget is protected.
//!
//! These replace the old "zero writes" evidence, which sent FC 0x06 straight to the simulator
//! and therefore only proved that the *simulator* refuses writes.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use sensifai_connector_runtime::{ApprovedOtEndpoint, BrokerLimits, OtEgressBroker, ProtocolGuard};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UnixStream};

/// Fake OT device: counts accepted sessions and every byte it receives.
async fn spawn_device() -> (std::net::SocketAddr, Arc<AtomicU64>, Arc<AtomicU64>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let sessions = Arc::new(AtomicU64::new(0));
    let bytes = Arc::new(AtomicU64::new(0));
    let (s, b) = (Arc::clone(&sessions), Arc::clone(&bytes));
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            s.fetch_add(1, Ordering::SeqCst);
            let b = Arc::clone(&b);
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    b.fetch_add(n as u64, Ordering::SeqCst);
                    // Echo so the client can observe forwarded requests.
                    if sock.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (addr, sessions, bytes)
}

fn adu(tx: u16, pdu: &[u8]) -> Vec<u8> {
    let mut v = tx.to_be_bytes().to_vec();
    v.extend_from_slice(&[0, 0]);
    v.extend_from_slice(&((pdu.len() + 1) as u16).to_be_bytes());
    v.push(1);
    v.extend_from_slice(pdu);
    v
}

async fn start(
    dir: &std::path::Path,
    addr: std::net::SocketAddr,
    guard: ProtocolGuard,
    limits: BrokerLimits,
) -> OtEgressBroker {
    let ep = ApprovedOtEndpoint {
        endpoint_id: "plc-1".into(),
        target_addr: addr,
        local_sandbox_port: 1502,
        protocol_name: "modbus-tcp".into(),
        guard,
    };
    let (broker, specs) = OtEgressBroker::start_with_limits(dir, &[ep], limits)
        .await
        .unwrap();
    assert_eq!(specs.len(), 1);
    broker
}

#[tokio::test]
async fn modbus_write_through_broker_never_reaches_device() {
    let td = tempfile::tempdir().unwrap();
    let (addr, _sessions, device_bytes) = spawn_device().await;
    let broker = start(
        td.path(),
        addr,
        ProtocolGuard::ModbusTcpReadOnly,
        BrokerLimits::default(),
    )
    .await;

    let mut conn = UnixStream::connect(td.path().join("ot-0.sock"))
        .await
        .unwrap();
    let read = adu(1, &[0x03, 0, 0, 0, 2]);
    conn.write_all(&read).await.unwrap();
    let mut echo = vec![0u8; read.len()];
    conn.read_exact(&mut echo).await.unwrap();
    assert_eq!(echo, read, "valid read must be forwarded");
    let before = device_bytes.load(Ordering::SeqCst);

    for write_pdu in [
        vec![0x06, 0, 0, 0x27, 0x0F],
        vec![0x10, 0, 0, 0, 1, 2, 0, 1],
        vec![0x05, 0, 1, 0xFF, 0],
    ] {
        let mut c = UnixStream::connect(td.path().join("ot-0.sock"))
            .await
            .unwrap();
        c.write_all(&adu(9, &write_pdu)).await.unwrap();
        let mut sink = Vec::new();
        // Broker closes the session on the violation.
        tokio::time::timeout(Duration::from_secs(2), c.read_to_end(&mut sink))
            .await
            .expect("session must be closed")
            .ok();
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        device_bytes.load(Ordering::SeqCst),
        before,
        "no byte of any write request may reach the device"
    );
    assert_eq!(broker.counters.guard_violations.load(Ordering::SeqCst), 3);
    broker.shutdown().await;
}

#[tokio::test]
async fn broker_refuses_sessions_beyond_the_per_endpoint_cap() {
    let td = tempfile::tempdir().unwrap();
    let (addr, device_sessions, _) = spawn_device().await;
    let limits = BrokerLimits {
        max_connections_per_endpoint: 2,
        ..BrokerLimits::default()
    };
    let broker = start(td.path(), addr, ProtocolGuard::OpaqueTransparent, limits).await;
    let sock = td.path().join("ot-0.sock");

    let mut held = Vec::new();
    for _ in 0..2 {
        let mut c = UnixStream::connect(&sock).await.unwrap();
        c.write_all(b"ping").await.unwrap();
        let mut b = [0u8; 4];
        c.read_exact(&mut b).await.unwrap();
        held.push(c);
    }
    // A flood of extra sessions is refused at the broker and never reaches the device.
    for _ in 0..20 {
        let mut c = UnixStream::connect(&sock).await.unwrap();
        let mut sink = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(2), c.read_to_end(&mut sink)).await;
    }
    assert_eq!(device_sessions.load(Ordering::SeqCst), 2);
    assert_eq!(
        broker.counters.connections_refused.load(Ordering::SeqCst),
        20
    );

    // Freeing a slot lets a new session through.
    drop(held.pop());
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut c = UnixStream::connect(&sock).await.unwrap();
    c.write_all(b"pong").await.unwrap();
    let mut b = [0u8; 4];
    c.read_exact(&mut b).await.unwrap();
    assert_eq!(device_sessions.load(Ordering::SeqCst), 3);
    broker.shutdown().await;
}

#[tokio::test]
async fn shutdown_tears_down_live_sessions() {
    let td = tempfile::tempdir().unwrap();
    let (addr, _, _) = spawn_device().await;
    let broker = start(
        td.path(),
        addr,
        ProtocolGuard::OpaqueTransparent,
        BrokerLimits::default(),
    )
    .await;
    let mut c = UnixStream::connect(td.path().join("ot-0.sock"))
        .await
        .unwrap();
    c.write_all(b"x").await.unwrap();
    let mut b = [0u8; 1];
    c.read_exact(&mut b).await.unwrap();

    broker.shutdown().await;
    let mut sink = Vec::new();
    let res = tokio::time::timeout(Duration::from_secs(2), c.read_to_end(&mut sink)).await;
    assert!(
        res.is_ok(),
        "in-flight session must be closed by broker shutdown"
    );
}

#[tokio::test]
async fn unreachable_device_hits_connect_timeout_and_frees_the_slot() {
    let td = tempfile::tempdir().unwrap();
    // TEST-NET-1 (RFC 5737) is non-routable: connect either times out or fails fast.
    let addr: std::net::SocketAddr = "192.0.2.1:502".parse().unwrap();
    let limits = BrokerLimits {
        max_connections_per_endpoint: 1,
        connect_timeout: Duration::from_millis(200),
        idle_timeout: Duration::from_secs(5),
    };
    let broker = start(td.path(), addr, ProtocolGuard::ModbusTcpReadOnly, limits).await;
    for _ in 0..2 {
        let mut c = UnixStream::connect(td.path().join("ot-0.sock"))
            .await
            .unwrap();
        let mut sink = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), c.read_to_end(&mut sink))
            .await
            .expect("broker must give up on the device within the connect timeout")
            .ok();
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(broker.counters.connect_failures.load(Ordering::SeqCst), 2);
    assert_eq!(
        broker.counters.connections_refused.load(Ordering::SeqCst),
        0
    );
    broker.shutdown().await;
}
