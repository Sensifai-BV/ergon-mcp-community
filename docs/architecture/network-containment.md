# Architecture: Network Containment & OT Boundary Enforcement

Implemented in [sandbox.rs](/crates/sensifai-connector-runtime/src/sandbox.rs), [sensifai-sandbox-exec.rs](/crates/sensifai-connector-runtime/src/bin/sensifai-sandbox-exec.rs), and [ipc_uds.rs](/crates/sensifai-connector-runtime/src/ipc_uds.rs). See ADR-012 in [decision-log.md](/docs/planning/decision-log.md).

## 1. Critical Empirical Discovery on Linux User-Session Egress Controls

Controlled lab testing on Ubuntu `26.04.1 LTS` (`Linux 7.0.0-48-generic`) proved two mechanisms are **NOT** safe assumptions when unprivileged:

1. **Unprivileged `systemd-run --user -p IPAddressDeny=any`** with `RestrictAddressFamilies="AF_UNIX AF_INET AF_INET6"` **silently permitted outbound connections to `1.1.1.1:80` and `8.8.8.8:53`** because cgroup eBPF socket filters require `CAP_BPF`/`CAP_NET_ADMIN`.
2. **Landlock `LANDLOCK_RULE_NET_PORT`** filters only TCP **port numbers**, not destination IP addresses, and does not filter UDP/ICMP. Allowing port `4840` via Landlock alone does not block `evil.example:4840`.

## 2. Default Deny-All Defense-in-Depth Topology

Sensifai therefore enforces **zero ambient IP routing** inside every connector sandbox:

1. **Plane Separation:**
   - **Gateway <-> Connector Local IPC:** Strictly over private `0700` dir / `0600` Unix Domain Socket (`/run/sensifai-ipc/conn/connector.sock` bind-mounted from host) authenticated via kernel `SO_PEERCRED` (`uid`, `gid`, and `/proc/<pid>/stat` ancestor chain matching the sandbox PID).
   - **Connector <-> Approved OT Target (Unprivileged Backend `UnprivilegedNetNsBroker`):**
     - `bwrap --unshare-net` creates an empty network namespace with loopback (`lo`) only—zero IPv4/IPv6 default routes, zero external NICs, zero lateral LAN interfaces, and no `/etc/resolv.conf`.
     - For each configured numeric `ApprovedOtEndpoint` (rejecting unspecified `0.0.0.0`/`::` and multicast), Supervisor runs a host-side `OtEgressBroker` bound to a private `0600` UDS (`/run/sensifai-ipc/bridge/ot-<idx>.sock`) that dials **only** that exact numeric `SocketAddr` (no DNS lookup).
     - Trusted `sensifai-sandbox-exec` (PID 1 in the private PID NS, with `PR_SET_DUMPABLE=0`) binds `127.0.0.1:<local_sandbox_port>` inside `--unshare-net` and forwards TCP streams to `/run/sensifai-ipc/bridge/ot-<idx>.sock`, then closes all extra FDs and forks the untrusted connector child.
   - **Untrusted Connector Child Cage:**
     - **Landlock FS** omits `/run/sensifai-ipc/bridge` from allowlisted paths, blocking direct socket access outside `conn/connector.sock`.
     - **Landlock `NET_PORT`** permits `CONNECT_TCP` **only** on `allowed_tcp_ports` (empty when zero OT endpoints approved), blocking `127.0.0.1:19100` (SIL control API) and all unapproved ports (`EACCES`).
     - **Seccomp-BPF** denies `AF_PACKET`, `AF_INET`/`AF_INET6` `SOCK_RAW`, and `SOCK_DGRAM` (blocking UDP DNS port `53` with `EPERM`).
2. **Privileged Production Host Backend (`PrivilegedNetNsNftablesSpec`):**
   - Rendered policy specification generates per-zone `table inet sensifai_<zone> { chain output { policy drop; ct state established,related accept; oifname "lo" accept; ip daddr <exact_ip> tcp dport <exact_port> accept; counter drop; } }` for rootful `ip netns` (`CAP_NET_ADMIN`) deployments connecting directly to IDMZ/historian endpoints without proxy indirection. (Live rootful execution was not run in this unprivileged session; ruleset rendering is unit-tested.)
3. **Remote Connectors:**
   - UDS trust model (`LocalUds`) is strictly prohibited for remote connectors; remote connectors require `TransportProfile::RemoteMtls` (HTTPS mTLS, server CA, client cert/key, explicit SAN identity pinning, non-wildcard CIDR allowlist).

## 3. Broker-Side Protocol Guard and Session Limits (added 2026-12-19)

Until 2026-12-19 the `OtEgressBroker` was a byte-transparent pipe, so v1.x read-only for PLC protocols depended only on connector code. Each `ApprovedOtEndpoint` now carries a mandatory `ProtocolGuard` (no default). The implementation is in `crates/sensifai-connector-runtime/src/egress_guard.rs`.

- **`ModbusTcpReadOnly`:** the broker reassembles every client-to-device MBAP frame and forwards only FC 0x01–0x04 (quantity 1..=2000 for bits, 1..=125 for registers, no 16-bit address overflow) and FC 0x2B/MEI 0x0E. Any other frame, a non-zero protocol id or a bad length closes the session, and no byte of the offending frame reaches the device (`guard_violations` counter).
- **`OpaqueTransparent`:** used for TLS transports (OPC UA SignAndEncrypt, Modbus TLS-802, MQTT/TLS). The bytes are opaque to the broker, so read-only there still depends on the connector's code and signature. Planned follow-up: a TLS-terminating guard.
- **`BrokerLimits`:** applies to all endpoints, with defaults of 2 concurrent sessions per endpoint (refused, never queued), a 5 s connect timeout and a 300 s idle timeout. Sessions live in a `JoinSet` and are aborted on broker shutdown. These limits protect PLCs' small TCP session budgets from a buggy or hostile connector.

Evidence: `crates/sensifai-connector-runtime/tests/egress_broker_guard.rs` (hermetic, tier 1).
