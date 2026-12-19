# Architecture: Connector Process & Resource Isolation

Implemented in [linux_abi.rs](/crates/sensifai-connector-runtime/src/linux_abi.rs), [sandbox.rs](/crates/sensifai-connector-runtime/src/sandbox.rs), and [sensifai-sandbox-exec.rs](/crates/sensifai-connector-runtime/src/bin/sensifai-sandbox-exec.rs).

## 1. Fail-Closed Enforcement Status

Before spawning any connector, `probe_kernel_isolation()` inspects the actual running kernel for:
- Landlock ABI version (`LANDLOCK_CREATE_RULESET_VERSION`, requires `ABI >= 4` for TCP port rules; host Linux `7.0.0-48` exposes `ABI v8`),
- Seccomp-BPF filter availability,
- Delegated cgroup v2 slice writability and active `cpu`, `memory`, `pids` controllers,
- Network/user namespace execution tooling (`bwrap` with Ubuntu AppArmor userns profile or `CAP_NET_ADMIN`).

Under `IsolationMode::ProductionMandatory`, `EnforcementStatus::evaluate` **rejects launch** if any mandatory primitive is missing—never silently falling back to an unrestricted child process.

## 2. Isolation Mechanisms & Classification

| Control | Implementation | Classification | Verified Host Behavior |
|---|---|---|---|
| **Shell-free exec** | `tokio::process::Command` -> `bwrap` -> `sensifai-sandbox-exec` -> `libc::execve` | Mandatory | Zero `/bin/sh` or shell interpolation anywhere in spawn chain. |
| **User/Mount/PID/IPC/UTS NS** | `bwrap --unshare-net --unshare-pid --unshare-ipc --unshare-uts --clearenv --die-with-parent --new-session` | Mandatory | Connector sees `<= 3` PIDs in `/proc`, private empty `/work`, read-only `/usr` & `/lib*`. |
| **Environment allowlist** | `cmd.env_clear()`, `--clearenv`, explicit map (`PATH`, `HOME`, `TMPDIR`, `SENSIFAI_CONNECTOR_UDS`) | Mandatory | Host/parent secrets absent inside sandbox (`env_keys` test verified). |
| **Delegated cgroup v2 leaf** | Direct `app.slice/sensifai-*.scope`: `memory.max`, `memory.swap.max=0`, `pids.max`, `cpu.max`, `cgroup.kill`; attached in `pre_exec` **before** `execve(bwrap)` | Mandatory (Production) | Fork bomb blocked (`EAGAIN`), 256 MiB OOM hog SIGKILLed at 48 MiB, CPU hog throttled (`cpu.stat nr_throttled > 0`). |
| **FD & Process RLIMITs** | `close_unneeded_fds`, `RLIMIT_CORE=0`, `RLIMIT_NOFILE`, `RLIMIT_FSIZE`, `PR_SET_PDEATHSIG=SIGKILL` | Mandatory | Core dumps disabled (`rlim_cur=0`); excess file opens fail `EMFILE`. |
| **Privilege Lock** | `PR_SET_NO_NEW_PRIVS=1`, unprivileged UID, zero capabilities | Mandatory | `NoNewPrivs: 1` verified inside running sandbox. |
| **Landlock FS (ABI v1+)** | Ruleset allowing RO (`/usr`, `/lib*`, `/sensifai/bin`, `/sensifai/etc`, `/proc/self`, explicit cert dirs) & RW (`/run/sensifai-ipc/conn`, `/work`, `/dev/null`) | Mandatory | `/etc/shadow`, `/usr` writes, host secrets, and `/run/sensifai-ipc/bridge` denied. |
| **Seccomp-BPF** | `PR_SET_SECCOMP(SECCOMP_MODE_FILTER)` checking `AUDIT_ARCH`, denying `ptrace`, `process_vm_*`, `mount`, `umount2`, `bpf`, `setns`, `unshare`, `kexec_load`, `init_module`, `perf_event_open`, `userfaultfd`, `keyctl`, `AF_PACKET`, IP `SOCK_RAW`, and IP `SOCK_DGRAM` (when `allow_udp_dns=false`) | Mandatory | `Seccomp: 2` verified; `ptrace`, `unshare`, `AF_PACKET`, IPv4 UDP/RAW return `EPERM`. |
| **AppArmor / SELinux** | Host `bwrap-userns-restrict` profile allows unprivileged `bwrap` NS under Ubuntu `apparmor_restrict_unprivileged_userns=1` | Platform-dependent | Verified active on Ubuntu `26.04.1` (`aa-status enabled`). Raw `unshare(CLONE_NEWUSER)` without AppArmor profile fails `EPERM`. |

## 3. Atomic `pre_exec` Cgroup Placement Finding

Lab testing proved that attaching a `bwrap` PID via `cgroup.procs` *after* `spawn()`—even with `--block-fd`—leaves `bwrap`'s already-cloned `--unshare-pid` inner child in the parent cgroup. Moving the open (`O_CLOEXEC`) `cgroup.procs` descriptor write into `cmd.pre_exec` (using async-signal-safe decimal stack formatting before `execve(bwrap)`) guarantees the `bwrap` monitor, inner PID namespace init, bridge, and connector child all inherit the enforced cgroup atomically from instruction zero.
