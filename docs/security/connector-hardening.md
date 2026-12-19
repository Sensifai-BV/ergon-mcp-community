# Security: Connector Hardening Standard

## 1. Mandatory Pre-Execution Controls

1. **Non-Writable Staging Directories:** Staging parents and binaries with group/world write bits (`mode & 0o022 != 0`), unknown UID (`!= 0 && != euid`), `..` traversal, or symlink components fail `InsecurePathPermissions` or `SymlinkDetected` prior to opening.
2. **Revocation, Expiry & Downgrade Floors:** Expired manifests (`now_unix > expires_at_unix`), revoked/grace-expired keys, unknown keys, platform/arch mismatches, Gateway SemVer mismatches, and SemVer downgrades fail closed before fork.
3. **Fail-Closed Isolation Gate:** `IsolationMode::ProductionMandatory` refuses launch (`RuntimeError::IsolationUnavailable`) unless Landlock FS+Net (`ABI >= 4`), Seccomp-BPF, delegated cgroups v2 (`cpu`, `memory`, `pids`), and namespace isolation are all active.

## 2. In-Sandbox Hardening Applied by `sensifai-sandbox-exec`

Applied after namespace creation and before `execve("/sensifai/bin/connector")`:

- **Close Inherited Descriptors:** `close_unneeded_fds(&[])` closes all descriptors `>= 3` (including bridge setup sockets before child runs).
- **Resource Limits & Parent Death Signal:**
  - `PR_SET_PDEATHSIG = SIGKILL`
  - `RLIMIT_CORE = 0`
  - `RLIMIT_NOFILE = manifest.resource_limits.max_open_files` (capped by `SupervisorCapabilityPolicy`)
  - `RLIMIT_FSIZE = 16 MiB`
- **Landlock Ruleset (`ABI >= 4`):**
  - Read+Exec only on `/usr`, `/lib`, `/lib64`, `/sensifai/bin`, `/sensifai/etc`, `/proc/self`, and explicitly authorized PKI cert RO paths.
  - RW restricted strictly to `/run/sensifai-ipc/conn`, `/work`, and `/dev/null` (excludes `/run/sensifai-ipc/bridge`, `/etc`, `/home`, and host filesystems).
  - TCP connect permitted exclusively on explicitly approved numeric `local_sandbox_port` values; `LANDLOCK_ACCESS_NET_BIND_TCP` handled and denied globally inside the connector child.
- **NoNewPrivs & Seccomp-BPF:**
  - `PR_SET_NO_NEW_PRIVS = 1`
  - `SECCOMP_MODE_FILTER` validates `AUDIT_ARCH`, denies `ptrace`, `process_vm_readv`, `process_vm_writev`, `mount`, `umount2`, `swapon`, `reboot`, `init_module`, `finit_module`, `bpf`, `perf_event_open`, `userfaultfd`, `keyctl`, `add_key`, `request_key`, `setns`, `unshare`, plus `socket(AF_PACKET, ...)` and `AF_INET`/`AF_INET6` `SOCK_RAW` and `SOCK_DGRAM` (unless `allow_udp_dns` is explicitly approved by Supervisor policy).
- **Non-Interactive IPC Limits:** `0700` IPC dir, `0600` socket perms, `SO_PEERCRED` PID-subtree check on every UDS connection/reconnect, bounded Tonic message sizes, and strict per-RPC timeouts.
