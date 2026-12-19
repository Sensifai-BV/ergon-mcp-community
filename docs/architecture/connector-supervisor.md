# Architecture: Connector Process Supervisor

## 1. Purpose and Authority Boundary

The Connector Process Supervisor ([supervisor.rs](/crates/sensifai-connector-runtime/src/supervisor.rs)) is the sole authority over connector discovery, verification, OS process creation, resource budgets, egress authorization, UDS IPC session authentication, lifecycle recovery, and quarantine.

**Governing invariant:** The connector is untrusted code regardless of language, vendor, signature, or claimed capabilities. A connector cannot spawn arbitrary shells, grant itself write or telemetry permissions, inspect host/supervisor memory or signing keys, terminate the Gateway, or operate with degraded mandatory isolation.

## 2. Architecture Selection Summary (ADR-011)

Per [decision-log.md](/docs/planning/decision-log.md) (ADR-011), Sensifai selected **Approach A (Native Linux Process Supervisor)** over spawning per-connector OCI containers (`docker run` / `runc`) because:

1. Avoids mounting `/var/run/docker.sock` into the Gateway runtime (which grants host-root privilege escalation).
2. Enables direct descriptor-based TOCTOU verification and sealed `memfd` execution without intermediate container registry pulls.
3. Preserves native UID/GID matching for Unix Domain Socket `SO_PEERCRED` (`uid=1000` -> `SO_PEERCRED uid=1000`) without rootless OCI UID remapping mismatches.
4. Delivers sub-40 ms cold sandbox launches and ~11–12 MiB worker cgroup memory overhead on tested hardware.

## 3. Core Components

- **`ConnectorSupervisor`** ([supervisor.rs](/crates/sensifai-connector-runtime/src/supervisor.rs)): Holds `SigningKeyTrustStore`, monotonic `VersionDowngradeGuard`, `SupervisorCapabilityPolicy`, offline `AuditPort` reference, runtime IPC root (`0700`), and the trusted `sensifai-sandbox-exec` binary path.
- **`ConnectorLifecycleFsm`** ([state_machine.rs](/crates/sensifai-connector-runtime/src/state_machine.rs)): Enforces legal state transitions across all 11 lifecycle states (`Discovered`, `Verified`, `Authorized`, `Starting`, `Running`, `Unhealthy`, `Stopping`, `Stopped`, `Crashed`, `Quarantined`, `Rejected`).
- **`load_and_verify_pinned`** ([toctou.rs](/crates/sensifai-connector-runtime/src/toctou.rs)): Performs symlink/permission checks, `O_RDONLY | O_NOFOLLOW` open, `fstat`, canonical Ed25519 + SHA-256 verification over the exact descriptor bytes, and copies verified executable bytes into an immutable sealed `memfd`.
- **`sensifai-sandbox-exec`** ([sensifai-sandbox-exec.rs](/crates/sensifai-connector-runtime/src/bin/sensifai-sandbox-exec.rs)): Trusted helper running inside bubblewrap namespaces that sets `RLIMIT_CORE=0`, `RLIMIT_NOFILE`, `RLIMIT_FSIZE`, `PR_SET_PDEATHSIG=SIGKILL`, Landlock FS + TCP port rules, `PR_SET_NO_NEW_PRIVS`, and Seccomp-BPF immediately before shell-free `execve`.
- **`HardenedUdsClient`** ([ipc_uds.rs](/crates/sensifai-connector-runtime/src/ipc_uds.rs)): Validates `0700` IPC dir / `0600` socket perms, verifies kernel `SO_PEERCRED` UID/GID/PID subtree ancestry, enforces `tonic` message limits and RPC deadlines, and verifies live `HandshakeResponse` against `AuthorizedConnectorPolicy`.

## 4. Launch & Verification Sequence

1. Check `sandbox_exec_bin` permissions (`lstat`, non-symlink, non-world-writable).
2. Verify connector package path, descriptor, SHA-256, Ed25519 signature, downgrade floor, expiry, and `SupervisorCapabilityPolicy` -> produces immutable `PinnedExecutable` (`sealed_memfd`).
3. Probe kernel isolation (`probe_kernel_isolation`) and fail closed via `EnforcementStatus::evaluate` if `IsolationMode::ProductionMandatory` lacks any mandatory primitive.
4. Start host-side `OtEgressBroker` for explicitly approved OT `SocketAddr` targets only (if any).
5. Create delegated cgroup v2 leaf (`memory.max`, `memory.swap.max=0`, `cpu.max`, `pids.max`) and open `cgroup.procs` (`O_CLOEXEC`).
6. Seal JSON `SandboxExecConfig` in a second `memfd` and spawn `bwrap` (with `cmd.env_clear()`, `setpgid(0,0)`, and atomic `cgroup.procs` attach inside `pre_exec` **before** `bwrap` clones namespaces).
7. Await `connector.sock` within `startup_timeout_ms`, enforce `0600`, verify `SO_PEERCRED`, perform `Handshake`, and verify live `CapabilityFlags`.
8. Transition FSM to `Running` and emit tamper-evident SHA-256 hash-chained `AuditRecord`.
