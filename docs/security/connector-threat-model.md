# Security: Connector Threat Model

## 1. Trust Boundaries

```
+-------------------------------------------------------------------+
| Gateway Core (Trusted Local Authority, Unprivileged Service UID)  |
| - SigningKeyTrustStore (Ed25519 + Revocation + Grace Rotation)    |
| - VersionDowngradeGuard & SupervisorCapabilityPolicy              |
| - ConnectorSupervisor -> OtEgressBroker -> Delegated Cgroup v2    |
+--------------------+---------------------------+------------------+
                     | UDS 0600 (SO_PEERCRED)    | O_RDONLY|O_NOFOLLOW ->
                     v                           | sealed memfd
+------------------------------------------------+------------------+
| Untrusted Connector Sandbox (bwrap + Landlock + Seccomp + cgroup) |
| - Empty netns (--unshare-net): ONLY lo + 127.0.0.1 approved ports |
| - Landlock ABI v8 FS + NET_PORT                                   |
| - Seccomp-BPF (no ptrace, unshare, setns, AF_PACKET, IP UDP/RAW)  |
| - Clean env (--clearenv), RLIMIT_CORE=0, NoNewPrivs=1             |
+--------------------+----------------------------------------------+
                     | Explicit Numeric SocketAddr (ApprovedOtEndpoint)
                     v
+-------------------------------------------------------------------+
| Isolated SIL Simulator / IDMZ Endpoint (Modbus, OPC UA)           |
| Zero direct SIS / Level-1 PLC write access in v1.x                |
+-------------------------------------------------------------------+
```

## 2. STRIDE Threat Matrix & Structural Mitigations

| Threat | Vector | Structural Mitigation | Verified Coverage |
|---|---|---|---|
| **Spoofing** | Unsigned/forged binary or impersonated UDS peer | Canonical Ed25519 + SHA-256 verification (`SigningKeyTrustStore`), UDS `0700`/`0600`, `SO_PEERCRED` UID/GID + `/proc/<pid>/stat` ancestor tree check | `manifest_state_toctou`, `adversarial_sandbox_matrix` |
| **Tampering** | TOCTOU disk binary swap between verify and exec; symlink hijack; manifest field mutation | `lstat` parent+path checks (`mode & 0o022 == 0`), `O_NOFOLLOW`, single-FD hash, immutable `memfd` (`F_SEAL_WRITE\|SHRINK\|GROW\|SEAL`), `--ro-bind-data`, domain-prefixed canonical JSON signature | `category_a_toctou_symlink_traversal_and_sealed_memfd_defense`, `category_a_manifest_signature_revocation_rotation_expiry_and_downgrade` |
| **Repudiation** | Silent crash, write attempt, or tampered audit trail | SHA-256 hash-chained `AuditRecord` entries via `AuditPort` + simulator-side `/audit` counters (`modbus_write_attempts`, `opcua_writes_executed`) | `matrix_a_b_c_d`, `sil_e2e_modbus_opcua_fault_injection_and_zero_writes` |
| **Information Disclosure** | Connector reads `/etc/shadow`, supervisor keys, env secrets (`LITELLM_MASTER_KEY`), or core dumps | Mount NS isolation (no host `/tmp` or `/home`), Landlock FS allowlist, `cmd.env_clear()` + `--clearenv`, `RLIMIT_CORE=0`, `PR_SET_DUMPABLE=0` on PID 1 bridge | `probe-escape` assertions in `adversarial_sandbox_matrix` |
| **Denial of Service** | Fork bomb, memory leak/OOM, CPU spin, FD exhaustion, oversized/hung RPC, SIGTERM immunity | `pre_exec` cgroup v2 (`pids.max`, `memory.max`, `memory.swap.max=0`, `cpu.max`), `RLIMIT_NOFILE`, Tonic message size cap, request deadlines, `killpg(-pid, SIGKILL)` + `cgroup.kill`, crash-loop quarantine | `matrix_b_d_resource_limits_write_claim_oversized_and_timeouts`, `matrix_e` |
| **Elevation / Write Injection** | Connector claims `supports_controlled_write=true`, invokes hidden write RPC, or downgrades binary | Structural absence of write RPCs in `connector.proto`, mandatory `supports_controlled_write=false`, `SupervisorCapabilityPolicy` independent ceiling, `VersionDowngradeGuard`, rogue-server cert fail-closed rejection | `claim-write`, `claim-alarm`, `/WriteTag` UNIMPLEMENTED check, `sil_e2e` |
