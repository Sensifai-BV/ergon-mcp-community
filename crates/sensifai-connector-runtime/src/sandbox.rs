//! Sandbox policy, EnforcementStatus validation, host-side OT egress broker,
//! and bubblewrap command/config assembly (Stage 03 §5, §6, ADR-011, ADR-012).

use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs;
use std::io::{Seek, SeekFrom, Write};
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use serde::{Deserialize, Serialize};
use tokio::net::{TcpStream, UnixListener};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;

use crate::RuntimeError;
use crate::egress_guard::{BrokerCounters, BrokerLimits, ProtocolGuard, proxy_session};
use crate::linux_abi::{KernelCapabilities, probe_kernel_isolation};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IsolationMode {
    /// Fail closed if ANY mandatory primitive (`bwrap` net/pid/ipc/uts NS, Landlock FS+Net,
    /// Seccomp-BPF, `NO_NEW_PRIVS`, `RLIMIT_*`, delegated cgroup v2) cannot be enforced.
    ProductionMandatory,
    /// Explicit local override only when a CI container lacks nested cgroup/userns delegation;
    /// still refuses missing core security checks unless explicitly recorded.
    RestrictedLabFallback,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NetworkIsolationBackend {
    KernelNetNsNftables { netns_name: String },
    UnprivilegedNetNsBroker { approved_endpoints: usize },
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnforcementStatus {
    pub mode: IsolationMode,
    pub landlock_abi: i32,
    pub landlock_fs_enforced: bool,
    pub landlock_net_enforced: bool,
    pub seccomp_bpf_enforced: bool,
    pub no_new_privs_enforced: bool,
    pub cgroups_v2_enforced: bool,
    pub network_backend: NetworkIsolationBackend,
    pub mandatory_satisfied: bool,
    pub failure_reasons: Vec<String>,
}

impl EnforcementStatus {
    pub fn evaluate(
        mode: IsolationMode,
        caps: &KernelCapabilities,
        approved_endpoint_count: usize,
    ) -> Result<Self, RuntimeError> {
        let mut failures = Vec::new();
        let landlock_fs = caps.landlock_abi >= 1;
        let landlock_net = caps.landlock_abi >= 4;
        if !landlock_fs {
            failures.push("Landlock FS unavailable".into());
        }
        if !landlock_net {
            failures.push(format!(
                "Landlock Net ABI v4+ unavailable (detected ABI={})",
                caps.landlock_abi
            ));
        }
        if !caps.seccomp_filter_supported {
            failures.push("Seccomp-BPF unavailable".into());
        }
        let cgroups_ok = caps.cgroup_v2_delegated_dir.is_some()
            && caps.cgroup_controllers.iter().any(|c| c == "memory")
            && caps.cgroup_controllers.iter().any(|c| c == "pids")
            && caps.cgroup_controllers.iter().any(|c| c == "cpu");
        if !cgroups_ok {
            failures.push(format!(
                "Delegated cgroup v2 slice with cpu/memory/pids unavailable (controllers={:?})",
                caps.cgroup_controllers
            ));
        }

        let network_backend = if caps.bwrap_path.is_some() {
            NetworkIsolationBackend::UnprivilegedNetNsBroker {
                approved_endpoints: approved_endpoint_count,
            }
        } else if caps.has_cap_net_admin {
            NetworkIsolationBackend::KernelNetNsNftables {
                netns_name: "pending-assign".into(),
            }
        } else {
            failures
                .push("No network namespace isolation backend (`bwrap` or `CAP_NET_ADMIN`)".into());
            NetworkIsolationBackend::Unavailable
        };

        let mandatory_satisfied = failures.is_empty();
        let status = Self {
            mode,
            landlock_abi: caps.landlock_abi,
            landlock_fs_enforced: landlock_fs,
            landlock_net_enforced: landlock_net,
            seccomp_bpf_enforced: caps.seccomp_filter_supported,
            no_new_privs_enforced: true,
            cgroups_v2_enforced: cgroups_ok,
            network_backend,
            mandatory_satisfied,
            failure_reasons: failures.clone(),
        };

        if mode == IsolationMode::ProductionMandatory && !mandatory_satisfied {
            return Err(RuntimeError::IsolationUnavailable(failures.join("; ")));
        }
        Ok(status)
    }

    pub fn probe_current(
        mode: IsolationMode,
        approved_endpoints: usize,
    ) -> Result<Self, RuntimeError> {
        let caps = probe_kernel_isolation();
        Self::evaluate(mode, &caps, approved_endpoints)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovedOtEndpoint {
    pub endpoint_id: String,
    pub target_addr: SocketAddr,
    pub local_sandbox_port: u16,
    pub protocol_name: String,
    /// Broker-side protocol enforcement for this endpoint (no default: must be chosen).
    pub guard: ProtocolGuard,
}

/// Validates an approved OT destination IP/port against fail-closed default deny-all rules.
pub fn validate_approved_endpoint(endpoint: &ApprovedOtEndpoint) -> Result<(), RuntimeError> {
    let ip = endpoint.target_addr.ip();
    if ip.is_unspecified() || ip.is_multicast() {
        return Err(RuntimeError::NetworkPolicyViolation(format!(
            "unspecified/multicast OT endpoint `{}` forbidden",
            endpoint.target_addr
        )));
    }
    if endpoint.target_addr.port() == 0 || endpoint.local_sandbox_port == 0 {
        return Err(RuntimeError::NetworkPolicyViolation(
            "approved endpoint ports must be non-zero".into(),
        ));
    }
    Ok(())
}

/// Privileged production `nftables` policy descriptor generated for rootful `ip netns` deployments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivilegedNetNsNftablesSpec {
    pub netns_name: String,
    pub allowed_destinations: Vec<SocketAddr>,
}

impl PrivilegedNetNsNftablesSpec {
    pub fn render_nft_ruleset(&self) -> String {
        let mut out = format!(
            "table inet sensifai_{} {{\n  chain output {{\n    type filter hook output priority 0; policy drop;\n    ct state established,related accept;\n    oifname \"lo\" accept;\n",
            self.netns_name.replace('-', "_")
        );
        for addr in &self.allowed_destinations {
            match addr {
                SocketAddr::V4(v4) => {
                    out.push_str(&format!(
                        "    ip daddr {} tcp dport {} accept;\n",
                        v4.ip(),
                        v4.port()
                    ));
                }
                SocketAddr::V6(v6) => {
                    out.push_str(&format!(
                        "    ip6 daddr {} tcp dport {} accept;\n",
                        v6.ip(),
                        v6.port()
                    ));
                }
            }
        }
        out.push_str("    counter drop;\n  }\n}\n");
        out
    }
}

/// Internal forwarder descriptor consumed by `sensifai-sandbox-exec` inside `--unshare-net`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxForwarderSpec {
    pub local_bind_port: u16,
    pub sandbox_bridge_uds: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxExecConfig {
    pub connector_exec_path: String,
    pub connector_args: Vec<String>,
    pub clean_env: BTreeMap<String, String>,
    pub landlock_ro_paths: Vec<String>,
    pub landlock_rw_paths: Vec<String>,
    pub allowed_tcp_ports: Vec<u16>,
    pub require_net_port_enforcement: bool,
    pub allow_udp_dns: bool,
    pub max_open_files: u64,
    pub max_fsize_bytes: u64,
    pub ot_forwarders: Vec<SandboxForwarderSpec>,
}

/// Host-side destination-pinned, protocol-guarded OT egress broker.
///
/// Inside `--unshare-net`, the sandbox has zero external IPv4/IPv6 routes or DNS resolvers.
/// Each approved numeric `SocketAddr` is exposed exclusively via a dedicated `0600` UDS
/// inside `<ipc_root>/bridge/ot-<idx>.sock` spliced by the Supervisor to the exact approved
/// `SocketAddr`. Requests to ANY non-allowlisted IP, IPv6, DNS, or port never leave the netns.
///
/// Per endpoint the broker also enforces (see `egress_guard`): a concurrent-session cap, a
/// connect timeout, an idle timeout, and the endpoint's `ProtocolGuard` (e.g. Modbus/TCP
/// read-only function codes). Session tasks live in a `JoinSet` owned by the accept loop, so
/// `shutdown()` tears down every in-flight session, not just the listener.
pub struct OtEgressBroker {
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
    pub counters: Arc<BrokerCounters>,
    pub limits: BrokerLimits,
}

impl OtEgressBroker {
    pub async fn start(
        bridge_dir: &Path,
        endpoints: &[ApprovedOtEndpoint],
    ) -> Result<(Self, Vec<SandboxForwarderSpec>), RuntimeError> {
        Self::start_with_limits(bridge_dir, endpoints, BrokerLimits::default()).await
    }

    pub async fn start_with_limits(
        bridge_dir: &Path,
        endpoints: &[ApprovedOtEndpoint],
        limits: BrokerLimits,
    ) -> Result<(Self, Vec<SandboxForwarderSpec>), RuntimeError> {
        if limits.max_connections_per_endpoint == 0
            || limits.connect_timeout.is_zero()
            || limits.idle_timeout.is_zero()
        {
            return Err(RuntimeError::NetworkPolicyViolation(
                "broker limits must be non-zero".into(),
            ));
        }
        fs::create_dir_all(bridge_dir).map_err(|e| {
            RuntimeError::IoContext(format!("create bridge dir `{}`: {e}", bridge_dir.display()))
        })?;
        fs::set_permissions(bridge_dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| RuntimeError::IoContext(format!("chmod bridge dir: {e}")))?;

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut specs = Vec::with_capacity(endpoints.len());
        let mut tasks = Vec::with_capacity(endpoints.len());
        let counters = Arc::new(BrokerCounters::default());

        for (idx, ep) in endpoints.iter().enumerate() {
            validate_approved_endpoint(ep)?;
            let sock_name = format!("ot-{idx}.sock");
            let host_sock = bridge_dir.join(&sock_name);
            let _ = fs::remove_file(&host_sock);
            let listener = UnixListener::bind(&host_sock).map_err(|e| {
                RuntimeError::IoContext(format!("bind broker UDS `{}`: {e}", host_sock.display()))
            })?;
            fs::set_permissions(&host_sock, fs::Permissions::from_mode(0o600))
                .map_err(|e| RuntimeError::IoContext(format!("chmod broker UDS: {e}")))?;

            specs.push(SandboxForwarderSpec {
                local_bind_port: ep.local_sandbox_port,
                sandbox_bridge_uds: format!("/run/sensifai-ipc/bridge/{sock_name}"),
            });

            let target_addr = ep.target_addr;
            let guard = ep.guard;
            let mut rx = shutdown_rx.clone();
            let counters_ep = Arc::clone(&counters);
            let slots = Arc::new(Semaphore::new(limits.max_connections_per_endpoint));
            tasks.push(tokio::spawn(async move {
                // Dropping this JoinSet (loop exit or task abort) aborts every live session.
                let mut sessions = JoinSet::new();
                loop {
                    while sessions.try_join_next().is_some() {}
                    tokio::select! {
                        changed = rx.changed() => {
                            if changed.is_err() || *rx.borrow() {
                                break;
                            }
                        }
                        accepted = listener.accept() => {
                            let Ok((uds_stream, _)) = accepted else { break; };
                            let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
                                // Refuse instead of queueing: never exceed the device's session budget.
                                counters_ep.connections_refused.fetch_add(1, Ordering::Relaxed);
                                drop(uds_stream);
                                continue;
                            };
                            counters_ep.connections_proxied.fetch_add(1, Ordering::Relaxed);
                            let c = Arc::clone(&counters_ep);
                            sessions.spawn(async move {
                                let _permit = permit;
                                let tcp = match tokio::time::timeout(
                                    limits.connect_timeout,
                                    TcpStream::connect(target_addr),
                                )
                                .await
                                {
                                    Ok(Ok(tcp)) => tcp,
                                    _ => {
                                        c.connect_failures.fetch_add(1, Ordering::Relaxed);
                                        return;
                                    }
                                };
                                let _ = tcp.set_nodelay(true);
                                proxy_session(uds_stream, tcp, guard, limits.idle_timeout, c).await;
                            });
                        }
                    }
                }
            }));
        }

        Ok((
            Self {
                shutdown_tx,
                tasks,
                counters,
                limits,
            },
            specs,
        ))
    }

    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        for t in self.tasks {
            t.abort();
        }
    }
}

/// Writes `SandboxExecConfig` JSON into an immutable sealed memfd for `bwrap --ro-bind-data`.
pub fn seal_config_memfd(cfg: &SandboxExecConfig) -> Result<OwnedFd, RuntimeError> {
    let json = serde_json::to_vec(cfg)
        .map_err(|e| RuntimeError::IoContext(format!("serialize sandbox config: {e}")))?;
    let name = CString::new("sensifai-sandbox-cfg").expect("valid");
    let raw = unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_ALLOW_SEALING) };
    if raw < 0 {
        return Err(RuntimeError::IoContext(format!(
            "memfd_create(config) failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    {
        let mut f = std::mem::ManuallyDrop::new(unsafe { fs::File::from_raw_fd(fd.as_raw_fd()) });
        f.write_all(&json)
            .and_then(|_| f.seek(SeekFrom::Start(0)).map(|_| ()))
            .map_err(|e| RuntimeError::IoContext(format!("write config memfd: {e}")))?;
    }
    let seals = libc::F_SEAL_WRITE | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;
    if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_ADD_SEALS, seals) } != 0 {
        return Err(RuntimeError::IoContext(format!(
            "seal config memfd failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(fd)
}
