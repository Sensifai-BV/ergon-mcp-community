# Testing: Docker Software-in-the-Loop (SIL) Simulator Lab

Location: [sil/](/sil) (`sil-sim-ot` server, `sil/docker-compose.yml`, and isolated test connector fixtures `sil/fixtures` + `sil/go-connector`).

**Important Boundary:** This environment is **Software-in-the-Loop (SIL) only**. It contains synthetic deterministic test values and no real plant credentials, live PLC connections, or Hardware-in-the-Loop (HIL) claims. SIL code is excluded from root Community workspace builds (`Cargo.toml` `[workspace.exclude]`).

## 1. Container & Simulator Architecture

- **Image (`sil/sim-ot/Dockerfile`):** Minimal `ubuntu:26.04` image running compiled `sil-sim-ot` (`async-opcua 0.19.0` server + `tokio-modbus 0.17.0` server) as unprivileged `UID 65534`.
- **Container Hardening (`sil/docker-compose.yml`):**
  - `read_only: true` root filesystem with private `tmpfs` `/var/lib/sensifai-sil` (`0700`, `uid=65534`).
  - `cap_drop: ALL` and `security_opt: no-new-privileges:true`.
  - Isolated Docker bridge network `sil_isolated` with `com.docker.network.bridge.enable_ip_masquerade: "false"` (observed: `CONTAINER_EGRESS_BLOCKED` on `1.1.1.1:80`).
  - Loopback-bound host test ports (`127.0.0.1` only):
    - `14840`: Primary OPC UA `Basic256Sha256 SignAndEncrypt` (`Tag_00000..Tag_00499`, read-only variables).
    - `14841`: Secondary rogue-certificate OPC UA listener for fail-closed certificate rejection testing.
    - `15020`: Modbus TCP simulator (deterministic `123.456f32` ABCD/CDAB/BADC/DCBA holding registers + `-42` int32 + coils/inputs).
    - `19100`: Host-only test-harness control & audit API (`/audit`, `/fault`, `/trusted-cert.der`) — **never** granted to connector sandboxes.

## 2. Simulator Fault Injection & Zero-Write Audit Telemetry

Runtime query controls on `127.0.0.1:19100/fault`:
- `latency_ms=<N>`: Delays Modbus replies by `<N>` ms to test timeout/latency handling.
- `malformed=1`: Forces malformed holding-register response length (`0xDEAD` 1-word reply for 2-word request) verifying connector preserves `DataQuality::BadData` + `None` instead of zero coercion.
- `disconnect_every=<N>`: Drops Modbus TCP stream every `<N>` connections verifying `DataQuality::BadComm` + clean recovery.

`GET /audit` reports `opcua_updates`, `opcua_writes_executed` (`0`), `modbus_reads`, `modbus_write_attempts`, and `modbus_writes_executed` (`0`). Any incoming Modbus write function code is rejected with `ExceptionCode::IllegalFunction` (`0x86` / `0x01`) while incrementing `modbus_write_attempts`.
