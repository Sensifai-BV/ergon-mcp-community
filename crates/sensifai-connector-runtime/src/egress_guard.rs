//! Protocol-aware read-only guard and connection limits for the host-side `OtEgressBroker`.
//!
//! Why this exists: before this module the broker was a byte-transparent pipe, so the v1.x
//! read-only guarantee for PLC protocols rested *only* on connector code (any signed connector
//! with write code could write to a PLC). For protocols whose framing the broker can see in
//! clear text, the broker now enforces read-only itself, outside the connector's trust boundary.
//!
//! Scope and honest limits:
//! - `ModbusTcpReadOnly`: every client->device Modbus/TCP ADU is parsed; only FC 0x01-0x04
//!   (with spec-valid quantities) and FC 0x2B/MEI 0x0E (Read Device Identification) pass.
//!   Any other function code, malformed MBAP header, or oversize frame closes the connection.
//! - `OpaqueTransparent`: bytes are copied unchanged. Required for encrypted transports
//!   (OPC UA SignAndEncrypt, Modbus/TCP Security TLS-802, MQTT over TLS) because TLS terminates
//!   inside the connector. For these, read-only still depends on the connector's code and its
//!   signature; a TLS-terminating broker is the follow-up.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Per-endpoint protocol enforcement applied by the broker. There is deliberately no `Default`:
/// every approved endpoint must state which guard it gets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProtocolGuard {
    /// Enforce Modbus/TCP read-only function codes at the broker (plain-text Modbus only).
    ModbusTcpReadOnly,
    /// Byte-transparent copy; read-only relies on the connector (encrypted/opaque protocols).
    OpaqueTransparent,
}

/// Availability limits protecting the OT device (PLCs often allow only 4-16 TCP sessions).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokerLimits {
    /// Concurrent proxied sessions per approved endpoint; extra connections are refused.
    pub max_connections_per_endpoint: usize,
    /// Upper bound on the TCP connect to the device.
    pub connect_timeout: Duration,
    /// Session closed when no byte moved in either direction for this long.
    pub idle_timeout: Duration,
}

impl Default for BrokerLimits {
    fn default() -> Self {
        Self {
            max_connections_per_endpoint: 2,
            connect_timeout: Duration::from_secs(5),
            idle_timeout: Duration::from_secs(300),
        }
    }
}

/// Observable broker counters (exported through `RuntimeMetricsSnapshot`).
#[derive(Debug, Default)]
pub struct BrokerCounters {
    pub connections_proxied: AtomicU64,
    pub connections_refused: AtomicU64,
    pub connect_failures: AtomicU64,
    pub idle_closures: AtomicU64,
    pub guard_violations: AtomicU64,
    pub bytes_proxied: AtomicU64,
}

/// Why the Modbus guard rejected a frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModbusGuardViolation {
    NonZeroProtocolId(u16),
    InvalidLength(u16),
    ForbiddenFunctionCode(u8),
    InvalidReadRequest { function: u8, reason: &'static str },
}

const MBAP_LEN: usize = 7;
/// MBAP `length` counts unit id + PDU; a Modbus PDU is at most 253 bytes.
const MAX_MBAP_LENGTH: u16 = 254;
/// Largest complete ADU we ever need to buffer.
pub const MAX_MODBUS_ADU: usize = MBAP_LEN - 1 + MAX_MBAP_LENGTH as usize;

/// Validates one complete client->device request PDU (function code first).
pub fn check_modbus_request_pdu(pdu: &[u8]) -> Result<(), ModbusGuardViolation> {
    let Some(&fc) = pdu.first() else {
        return Err(ModbusGuardViolation::InvalidLength(1));
    };
    match fc {
        0x01..=0x04 => {
            if pdu.len() != 5 {
                return Err(ModbusGuardViolation::InvalidReadRequest {
                    function: fc,
                    reason: "read request PDU must be exactly 5 bytes",
                });
            }
            let qty = u16::from_be_bytes([pdu[3], pdu[4]]);
            let max = if fc <= 0x02 { 2000 } else { 125 };
            if qty == 0 || qty > max {
                return Err(ModbusGuardViolation::InvalidReadRequest {
                    function: fc,
                    reason: "quantity outside Modbus spec bounds",
                });
            }
            let start = u16::from_be_bytes([pdu[1], pdu[2]]);
            if u32::from(start) + u32::from(qty) > 0x1_0000 {
                return Err(ModbusGuardViolation::InvalidReadRequest {
                    function: fc,
                    reason: "address range overflows 16-bit space",
                });
            }
            Ok(())
        }
        0x2B => {
            // Only MEI 0x0E Read Device Identification; MEI 0x0D (CANopen) is refused.
            if pdu.len() == 4 && pdu[1] == 0x0E && (1..=4).contains(&pdu[2]) {
                Ok(())
            } else {
                Err(ModbusGuardViolation::InvalidReadRequest {
                    function: fc,
                    reason: "only MEI 0x0E Read Device Identification (code 1..=4) is allowed",
                })
            }
        }
        other => Err(ModbusGuardViolation::ForbiddenFunctionCode(other)),
    }
}

/// Incremental Modbus/TCP request framer: feed raw client bytes, get back the number of bytes
/// that form complete, validated ADUs and may be forwarded.
#[derive(Debug, Default)]
pub struct ModbusRequestGuard {
    buf: Vec<u8>,
}

impl ModbusRequestGuard {
    /// Appends `input`; returns the validated, complete ADUs ready to forward (possibly empty).
    pub fn push(&mut self, input: &[u8]) -> Result<Vec<u8>, ModbusGuardViolation> {
        self.buf.extend_from_slice(input);
        let mut out = Vec::new();
        loop {
            if self.buf.len() < MBAP_LEN {
                break;
            }
            let proto = u16::from_be_bytes([self.buf[2], self.buf[3]]);
            if proto != 0 {
                return Err(ModbusGuardViolation::NonZeroProtocolId(proto));
            }
            let len = u16::from_be_bytes([self.buf[4], self.buf[5]]);
            if !(2..=MAX_MBAP_LENGTH).contains(&len) {
                return Err(ModbusGuardViolation::InvalidLength(len));
            }
            let adu_len = MBAP_LEN - 1 + len as usize;
            if self.buf.len() < adu_len {
                break;
            }
            check_modbus_request_pdu(&self.buf[MBAP_LEN..adu_len])?;
            out.extend(self.buf.drain(..adu_len));
        }
        Ok(out)
    }

    pub fn buffered(&self) -> usize {
        self.buf.len()
    }
}

struct Activity {
    origin: Instant,
    last_ms: AtomicU64,
}

impl Activity {
    fn new() -> Self {
        Self {
            origin: Instant::now(),
            last_ms: AtomicU64::new(0),
        }
    }
    fn touch(&self) {
        self.last_ms
            .store(self.origin.elapsed().as_millis() as u64, Ordering::Relaxed);
    }
    fn idle_for(&self) -> Duration {
        let now = self.origin.elapsed().as_millis() as u64;
        Duration::from_millis(now.saturating_sub(self.last_ms.load(Ordering::Relaxed)))
    }
}

async fn pump_transparent<R, W>(
    mut r: R,
    mut w: W,
    activity: Arc<Activity>,
    counters: Arc<BrokerCounters>,
) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        let n = r.read(&mut buf).await?;
        if n == 0 {
            let _ = w.shutdown().await;
            return Ok(());
        }
        activity.touch();
        w.write_all(&buf[..n]).await?;
        counters
            .bytes_proxied
            .fetch_add(n as u64, Ordering::Relaxed);
    }
}

async fn pump_modbus_requests<R, W>(
    mut r: R,
    mut w: W,
    activity: Arc<Activity>,
    counters: Arc<BrokerCounters>,
) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut guard = ModbusRequestGuard::default();
    let mut buf = vec![0u8; MAX_MODBUS_ADU];
    loop {
        let n = r.read(&mut buf).await?;
        if n == 0 {
            let _ = w.shutdown().await;
            return Ok(());
        }
        activity.touch();
        match guard.push(&buf[..n]) {
            Ok(frames) => {
                if !frames.is_empty() {
                    w.write_all(&frames).await?;
                    counters
                        .bytes_proxied
                        .fetch_add(frames.len() as u64, Ordering::Relaxed);
                }
            }
            Err(violation) => {
                counters.guard_violations.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(
                    ?violation,
                    "OT egress broker blocked non-read-only Modbus request; closing session"
                );
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("modbus read-only guard: {violation:?}"),
                ));
            }
        }
    }
}

/// Proxies one connector session to the device under `guard`, enforcing the idle timeout.
/// `client` is the connector side (sandbox bridge UDS), `device` the OT endpoint.
pub async fn proxy_session<C, D>(
    client: C,
    device: D,
    guard: ProtocolGuard,
    idle_timeout: Duration,
    counters: Arc<BrokerCounters>,
) where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    D: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (cr, cw) = tokio::io::split(client);
    let (dr, dw) = tokio::io::split(device);
    let activity = Arc::new(Activity::new());

    let upstream = {
        let (a, c) = (Arc::clone(&activity), Arc::clone(&counters));
        async move {
            match guard {
                ProtocolGuard::ModbusTcpReadOnly => pump_modbus_requests(cr, dw, a, c).await,
                ProtocolGuard::OpaqueTransparent => pump_transparent(cr, dw, a, c).await,
            }
        }
    };
    let downstream = pump_transparent(dr, cw, Arc::clone(&activity), Arc::clone(&counters));
    let watchdog = {
        let a = Arc::clone(&activity);
        async move {
            let tick = (idle_timeout / 4).max(Duration::from_millis(10));
            loop {
                tokio::time::sleep(tick).await;
                if a.idle_for() >= idle_timeout {
                    return;
                }
            }
        }
    };

    // Any direction ending (EOF, error, guard violation) or idling out tears the session down;
    // dropping the halves closes both sockets.
    tokio::select! {
        _ = upstream => {}
        _ = downstream => {}
        _ = watchdog => {
            counters.idle_closures.fetch_add(1, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn adu(tx: u16, unit: u8, pdu: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&tx.to_be_bytes());
        v.extend_from_slice(&0u16.to_be_bytes());
        v.extend_from_slice(&((pdu.len() + 1) as u16).to_be_bytes());
        v.push(unit);
        v.extend_from_slice(pdu);
        v
    }

    #[test]
    fn allows_every_read_function_code() {
        for fc in 0x01..=0x04u8 {
            let mut g = ModbusRequestGuard::default();
            let frame = adu(1, 1, &[fc, 0x00, 0x10, 0x00, 0x0A]);
            assert_eq!(g.push(&frame).unwrap(), frame, "fc {fc:#04x}");
        }
        let mut g = ModbusRequestGuard::default();
        let id = adu(2, 1, &[0x2B, 0x0E, 0x01, 0x00]);
        assert_eq!(g.push(&id).unwrap(), id);
    }

    #[test]
    fn blocks_every_write_and_diagnostic_function_code() {
        // 0x05/0x06/0x0F/0x10 writes, 0x16 mask write, 0x17 read/write, 0x08 diagnostics,
        // 0x14/0x15 file records, 0x18 FIFO, 0x2B/0x0D CANopen.
        for pdu in [
            vec![0x05, 0, 1, 0xFF, 0],
            vec![0x06, 0, 0, 0x27, 0x0F],
            vec![0x0F, 0, 0, 0, 8, 1, 0xFF],
            vec![0x10, 0, 0, 0, 1, 2, 0, 1],
            vec![0x16, 0, 0, 0, 0, 0, 0],
            vec![0x17, 0, 0, 0, 1, 0, 0, 0, 1, 2, 0, 1],
            vec![0x08, 0, 1, 0, 0],
            vec![0x15, 0],
            vec![0x2B, 0x0D, 0, 0],
            vec![0x5A, 0, 0],
        ] {
            let mut g = ModbusRequestGuard::default();
            assert!(
                g.push(&adu(1, 1, &pdu)).is_err(),
                "pdu {pdu:02x?} must be blocked"
            );
        }
    }

    #[test]
    fn smuggled_write_after_valid_read_is_blocked_and_nothing_after_it_passes() {
        let mut g = ModbusRequestGuard::default();
        let mut stream = adu(1, 1, &[0x03, 0, 0, 0, 2]);
        stream.extend(adu(2, 1, &[0x06, 0, 0, 0x12, 0x34]));
        assert!(g.push(&stream).is_err());
    }

    #[test]
    fn reassembles_frames_split_across_reads() {
        let mut g = ModbusRequestGuard::default();
        let frame = adu(7, 3, &[0x04, 0, 0, 0, 125]);
        assert!(g.push(&frame[..4]).unwrap().is_empty());
        assert!(g.push(&frame[4..9]).unwrap().is_empty());
        assert_eq!(g.push(&frame[9..]).unwrap(), frame);
        assert_eq!(g.buffered(), 0);
    }

    #[test]
    fn rejects_malformed_headers_and_out_of_spec_quantities() {
        let mut bad_proto = adu(1, 1, &[0x03, 0, 0, 0, 1]);
        bad_proto[3] = 1;
        assert!(matches!(
            ModbusRequestGuard::default().push(&bad_proto),
            Err(ModbusGuardViolation::NonZeroProtocolId(1))
        ));
        let mut huge = adu(1, 1, &[0x03, 0, 0, 0, 1]);
        huge[4] = 0x10;
        assert!(ModbusRequestGuard::default().push(&huge).is_err());
        for pdu in [
            [0x03, 0, 0, 0, 0],       // zero quantity
            [0x03, 0, 0, 0, 126],     // > 125 registers
            [0x01, 0, 0, 0x07, 0xD1], // > 2000 coils
            [0x04, 0xFF, 0xFF, 0, 2], // address overflow
        ] {
            assert!(
                ModbusRequestGuard::default()
                    .push(&adu(1, 1, &pdu))
                    .is_err()
            );
        }
        // Read request with trailing bytes.
        assert!(
            ModbusRequestGuard::default()
                .push(&adu(1, 1, &[0x03, 0, 0, 0, 1, 0]))
                .is_err()
        );
    }

    #[tokio::test]
    async fn proxy_session_forwards_reads_and_cuts_session_on_write() {
        let (client, mut client_peer) = tokio::io::duplex(1024);
        let (device, mut device_peer) = tokio::io::duplex(1024);
        let counters = Arc::new(BrokerCounters::default());
        let task = tokio::spawn(proxy_session(
            client,
            device,
            ProtocolGuard::ModbusTcpReadOnly,
            Duration::from_secs(5),
            Arc::clone(&counters),
        ));

        let read = adu(1, 1, &[0x03, 0, 0, 0, 1]);
        client_peer.write_all(&read).await.unwrap();
        let mut got = vec![0u8; read.len()];
        device_peer.read_exact(&mut got).await.unwrap();
        assert_eq!(got, read);

        client_peer
            .write_all(&adu(2, 1, &[0x06, 0, 0, 0, 1]))
            .await
            .unwrap();
        task.await.unwrap();
        let mut rest = Vec::new();
        device_peer.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty(), "write frame must never reach the device");
        assert_eq!(counters.guard_violations.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn proxy_session_closes_idle_sessions() {
        let (client, _client_peer) = tokio::io::duplex(64);
        let (device, _device_peer) = tokio::io::duplex(64);
        let counters = Arc::new(BrokerCounters::default());
        tokio::time::timeout(
            Duration::from_secs(2),
            proxy_session(
                client,
                device,
                ProtocolGuard::OpaqueTransparent,
                Duration::from_millis(50),
                Arc::clone(&counters),
            ),
        )
        .await
        .expect("idle session must be torn down");
        assert_eq!(counters.idle_closures.load(Ordering::Relaxed), 1);
    }
}
