# Isolated Connector Runtime & SDK Contract

## 1. Design Invariants
1. **Out-of-Process Isolation:** Every protocol driver runs in an isolated OS subprocess (or OCI sidecar) with cgroups CPU/memory/FD caps and restricted network egress. A driver panic, CVE crash (e.g., `gopcua` recursion), or memory leak must not crash the Gateway Core.
2. **License Firewall:** Out-of-process IPC legally isolates Apache-2.0 Gateway Core from MPL-2.0 (`async-opcua`) or commercial/GPLv3 Enterprise connectors (`libiec61850`, `stepfunc/dnp3` OEM).
3. **Signed Manifests:** Each connector ships `connector.manifest.yaml` with protocol, version, `CapabilityFlags`, required ports, SPDX license, and Ed25519 signature + SHA-256 digest verified at spawn.
4. **Structural Read-Only Enforcement (v1.x):** The v1.x IPC contract (`sensifai.connector.v1.IndustrialConnector`) contains **zero write/method/ack RPCs**, and `supports_controlled_write` is structurally `false`.
5. **Bounded Connection & Backpressure:** Per-IP connection pools (respecting S7-1200 8-session limits and half-duplex RS-485 mutexes), bounded ring buffers, disk-backed store-and-forward, and exponential jitter reconnect with `TransferSubscriptions` / Sparkplug `Rebirth`.

## 2. IPC Evaluation (Stage 01 PoC Target)
- **Primary Candidate:** Pure **gRPC over Unix Domain Sockets (UDS)** with Protobuf v1 (`IndustrialConnector` service: `Handshake`, `HealthCheck`, `DiagnoseConnection`, `Browse`, `DescribeNode`, `ReadBatch`, `Subscribe`, `QueryHistory`, `QueryAlarms`). Language-neutral across Go, Rust, C#/.NET, and C/C++.
- **Alternative 1:** `hashicorp/go-plugin` (only if Gateway Core is Go; still uses gRPC over UDS/stdio).
## 3. Stage 02 Implementation Mapping (`crates/sensifai-connector-proto`)
- **Implemented & Tested:**
  - Versioned Protobuf contract: [connector.proto](/crates/sensifai-connector-proto/proto/sensifai/connector/v1/connector.proto) (`Handshake`, `HealthCheck`, `DiagnoseConnection`, `Browse`, `DescribeNode`, `ReadBatch`, `Subscribe`, `QueryHistory`, `QueryAlarms` — structurally zero write RPCs).
  - Signed manifest + SHA-256 + Ed25519 verification (`verify_manifest_and_binary`, `verify_handshake_response`).
  - Explicit `TransportProfile`: `LocalUds` (same-host, `require_same_uid=true`) vs. `RemoteMtls` (`https://`, client+server PEMs + CA pinning, peer SAN allowlist, non-wildcard CIDR allowlist, explicit authz).
  - Regression-enforced `OpcUaConnectorConfig` (`max_array_length >= max_notifications_per_publish`, fail-closed PKI).
- **Deferred to Stage 03–04:** OS process supervisor, cgroups containment, and production OPC UA / Modbus / MQTT / Sparkplug B workers.
