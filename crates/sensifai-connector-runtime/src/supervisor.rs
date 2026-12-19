//! Fail-closed Connector Process Supervisor (Stage 03 §4, §5, §6, §7, §8).

use std::collections::BTreeMap;
use std::fs;
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use sensifai_application::AuditPort;
use sensifai_connector_proto::{
    AuthorizedConnectorPolicy, SignedConnectorPackageManifest, SigningKeyTrustStore,
    SupervisorCapabilityPolicy, VersionDowngradeGuard, pb::health_check_response::ServingStatus,
};
use sensifai_domain::{AuditOutcome, AuditRecord, TenantId, ToolRiskTier};
use tokio::process::{Child, Command};
use tokio::time::sleep;

use crate::RuntimeError;
use crate::ipc_uds::{HardenedUdsClient, VerifiedPeerCred};
use crate::linux_abi::{CgroupV2Leaf, probe_kernel_isolation};
use crate::sandbox::{
    ApprovedOtEndpoint, EnforcementStatus, IsolationMode, OtEgressBroker, SandboxExecConfig,
    seal_config_memfd, validate_approved_endpoint,
};
use crate::state_machine::{ConnectorLifecycleFsm, ConnectorState};
use crate::toctou::{BinaryVerifyOptions, load_and_verify_pinned};

#[derive(Debug, Clone)]
pub struct RestartPolicy {
    pub max_restarts_before_quarantine: u32,
    pub base_backoff_ms: u64,
    pub max_backoff_ms: u64,
}

impl Default for RestartPolicy {
    fn default() -> Self {
        Self {
            max_restarts_before_quarantine: 3,
            base_backoff_ms: 50,
            max_backoff_ms: 2_000,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ConnectorLaunchSpec {
    pub connector_binary_path: PathBuf,
    pub manifest: SignedConnectorPackageManifest,
    pub approved_ot_endpoints: Vec<ApprovedOtEndpoint>,
    pub extra_args: Vec<String>,
    pub extra_ro_paths: Vec<PathBuf>,
    pub extra_env_allowlist: BTreeMap<String, String>,
    pub isolation_mode: IsolationMode,
    pub verify_options: BinaryVerifyOptions,
    pub restart_policy: RestartPolicy,
}

#[derive(Debug)]
pub struct RuntimeMetricsSnapshot {
    pub verify_latency_us: u64,
    pub launch_latency_us: u64,
    pub cgroup_memory_bytes: Option<u64>,
    pub peer_cred: VerifiedPeerCred,
    pub enforcement: EnforcementStatus,
}

/// Active supervised connector instance isolated inside namespaces, cgroup v2, Landlock, and Seccomp.
pub struct SupervisedConnector {
    fsm: ConnectorLifecycleFsm,
    spec: ConnectorLaunchSpec,
    policy: AuthorizedConnectorPolicy,
    pub enforcement: EnforcementStatus,
    pub client: Option<HardenedUdsClient>,
    pub metrics: Option<RuntimeMetricsSnapshot>,
    child: Option<Child>,
    child_pid: Option<u32>,
    cgroup: Option<CgroupV2Leaf>,
    egress_broker: Option<OtEgressBroker>,
    runtime_dir: PathBuf,
    host_uds_path: PathBuf,
    sandbox_exec_bin: PathBuf,
    audit_port: Arc<dyn AuditPort>,
    tenant_id: TenantId,
}

impl SupervisedConnector {
    pub fn spec(&self) -> &ConnectorLaunchSpec {
        &self.spec
    }

    pub fn fsm(&self) -> &ConnectorLifecycleFsm {
        &self.fsm
    }

    pub fn state(&self) -> ConnectorState {
        self.fsm.state()
    }

    pub fn host_uds_path(&self) -> &Path {
        &self.host_uds_path
    }

    pub fn runtime_dir(&self) -> &Path {
        &self.runtime_dir
    }

    pub fn cgroup_memory_current(&self) -> Option<u64> {
        self.cgroup.as_ref().and_then(|c| c.read_memory_current())
    }

    pub fn cgroup_cpu_throttled(&self) -> Option<(u64, u64)> {
        self.cgroup.as_ref().and_then(|c| c.read_cpu_throttled())
    }

    pub fn egress_stats(&self) -> Option<(u64, u64)> {
        self.egress_broker.as_ref().map(|b| {
            (
                b.counters
                    .connections_proxied
                    .load(std::sync::atomic::Ordering::Relaxed),
                b.counters
                    .bytes_proxied
                    .load(std::sync::atomic::Ordering::Relaxed),
            )
        })
    }

    /// Broker counters (refused sessions, guard violations, idle closures, ...).
    pub fn egress_counters(&self) -> Option<std::sync::Arc<crate::egress_guard::BrokerCounters>> {
        self.egress_broker
            .as_ref()
            .map(|b| std::sync::Arc::clone(&b.counters))
    }

    pub fn child_pid(&self) -> Option<u32> {
        self.child_pid
    }

    /// Runs `try_wait` against OS child PID to detect silent or sudden worker crashes.
    pub fn poll_process_status(
        &mut self,
    ) -> Result<Option<std::process::ExitStatus>, RuntimeError> {
        let Some(child) = self.child.as_mut() else {
            return Ok(None);
        };
        match child.try_wait() {
            Ok(Some(status)) => {
                if self.fsm.state() != ConnectorState::Stopping
                    && self.fsm.state() != ConnectorState::Stopped
                {
                    let _ = self.fsm.transition(
                        ConnectorState::Crashed,
                        now_ns(),
                        format!("worker exited unexpectedly with status {status}"),
                    );
                    let _ = self.record_audit(
                        AuditOutcome::UpstreamBadComm,
                        format!(
                            "connector={} state=Crashed exit={status}",
                            self.fsm.connector_id()
                        ),
                    );
                }
                Ok(Some(status))
            }
            Ok(None) => Ok(None),
            Err(e) => Err(RuntimeError::IoContext(format!("try_wait failed: {e}"))),
        }
    }

    /// Performs live gRPC `HealthCheck` RPC over UDS and transitions `Running <-> Unhealthy`
    /// or `Crashed` if process exited.
    pub async fn check_health(&mut self) -> Result<ServingStatus, RuntimeError> {
        if let Some(status) = self.poll_process_status()? {
            return Err(RuntimeError::IpcFailed(format!(
                "connector process terminated ({status})"
            )));
        }
        let Some(client) = self.client.as_mut() else {
            return Err(RuntimeError::IpcFailed("no active UDS client".into()));
        };
        match client.health_check().await {
            Ok(resp) => {
                let s = ServingStatus::try_from(resp.status).unwrap_or(ServingStatus::Unspecified);
                match s {
                    ServingStatus::Serving => {
                        if self.fsm.state() == ConnectorState::Unhealthy {
                            self.fsm.transition(
                                ConnectorState::Running,
                                now_ns(),
                                "recovered to SERVING",
                            )?;
                        }
                    }
                    ServingStatus::Degraded
                    | ServingStatus::NotServing
                    | ServingStatus::Unspecified => {
                        if self.fsm.state() == ConnectorState::Running {
                            self.fsm.transition(
                                ConnectorState::Unhealthy,
                                now_ns(),
                                format!("health status {s:?}: {}", resp.detail),
                            )?;
                        }
                    }
                }
                Ok(s)
            }
            Err(e) => {
                let _ = self.poll_process_status();
                if self.fsm.state() == ConnectorState::Running {
                    let _ = self.fsm.transition(
                        ConnectorState::Unhealthy,
                        now_ns(),
                        format!("health check error: {e}"),
                    );
                }
                Err(e)
            }
        }
    }

    /// Performs controlled crash recovery with exponential backoff and quarantine threshold.
    pub async fn handle_crash_and_maybe_recover(
        &mut self,
        trust_store: &SigningKeyTrustStore,
        downgrade_guard: &mut VersionDowngradeGuard,
        cap_policy: &SupervisorCapabilityPolicy,
    ) -> Result<ConnectorState, RuntimeError> {
        if self.fsm.state() == ConnectorState::Quarantined {
            return Err(RuntimeError::ConnectorQuarantined(
                self.fsm.connector_id().to_string(),
            ));
        }
        if self.fsm.state() == ConnectorState::Running
            || self.fsm.state() == ConnectorState::Starting
        {
            let _ = self
                .fsm
                .transition(ConnectorState::Crashed, now_ns(), "handling crash");
        }
        self.cleanup_child_and_ipc().await;

        let attempts = self.fsm.increment_restart_attempts();
        if attempts > self.spec.restart_policy.max_restarts_before_quarantine {
            self.fsm.transition(
                ConnectorState::Quarantined,
                now_ns(),
                format!(
                    "crash-loop threshold exceeded ({attempts} > {})",
                    self.spec.restart_policy.max_restarts_before_quarantine
                ),
            )?;
            let _ = self.record_audit(
                AuditOutcome::DeniedSafetyInvariant,
                format!(
                    "connector={} QUARANTINED after {attempts} restarts",
                    self.fsm.connector_id()
                ),
            );
            return Ok(ConnectorState::Quarantined);
        }

        let shift = (attempts.saturating_sub(1)).min(10);
        let backoff_ms = self
            .spec
            .restart_policy
            .base_backoff_ms
            .saturating_mul(1u64 << shift)
            .min(self.spec.restart_policy.max_backoff_ms);
        sleep(Duration::from_millis(backoff_ms)).await;

        self.start_verified_sandbox(trust_store, downgrade_guard, cap_policy)
            .await?;
        Ok(self.fsm.state())
    }

    /// Graceful SIGTERM followed by forced process-group `SIGKILL` and atomic `cgroup.kill`.
    pub async fn stop(&mut self) -> Result<(), RuntimeError> {
        if matches!(
            self.fsm.state(),
            ConnectorState::Stopped | ConnectorState::Rejected
        ) {
            return Ok(());
        }
        if ConnectorLifecycleFsm::can_transition(self.fsm.state(), ConnectorState::Stopping) {
            self.fsm
                .transition(ConnectorState::Stopping, now_ns(), "graceful stop")?;
        }

        let shutdown_budget =
            Duration::from_millis(self.spec.manifest.resource_limits.shutdown_timeout_ms);
        if let Some(pid) = self.child_pid {
            unsafe {
                libc::kill(-(pid as i32), libc::SIGTERM);
            }
        }
        if let Some(mut child) = self.child.take() {
            let exited = tokio::time::timeout(shutdown_budget, child.wait()).await;
            if exited.is_err() {
                if let Some(pid) = self.child_pid {
                    unsafe {
                        libc::kill(-(pid as i32), libc::SIGKILL);
                    }
                }
                let _ = child.kill().await;
                let _ = child.wait().await;
            }
        }
        self.cleanup_child_and_ipc().await;
        if ConnectorLifecycleFsm::can_transition(self.fsm.state(), ConnectorState::Stopped) {
            self.fsm
                .transition(ConnectorState::Stopped, now_ns(), "stopped cleanly")?;
        }
        let _ = self.record_audit(
            AuditOutcome::Allowed,
            format!(
                "connector={} state={:?}",
                self.fsm.connector_id(),
                self.fsm.state()
            ),
        );
        Ok(())
    }

    /// Operator explicit quarantine clearance (`Quarantined -> Stopped`).
    pub fn clear_quarantine(&mut self, operator_reason: &str) -> Result<(), RuntimeError> {
        if self.fsm.state() != ConnectorState::Quarantined {
            return Err(RuntimeError::IllegalStateTransition {
                connector_id: self.fsm.connector_id().to_string(),
                from: self.fsm.state(),
                to: ConnectorState::Stopped,
            });
        }
        self.fsm.reset_restart_attempts();
        self.fsm.transition(
            ConnectorState::Stopped,
            now_ns(),
            format!("operator quarantine cleared: {operator_reason}"),
        )?;
        Ok(())
    }

    async fn cleanup_child_and_ipc(&mut self) {
        self.client = None;
        if let Some(mut child) = self.child.take() {
            if let Some(pid) = self.child_pid {
                unsafe {
                    libc::kill(-(pid as i32), libc::SIGKILL);
                }
            }
            let _ = child.kill().await;
            let _ = child.wait().await;
        }
        self.child_pid = None;
        if let Some(cg) = self.cgroup.take() {
            cg.kill_and_cleanup();
        }
        if let Some(broker) = self.egress_broker.take() {
            broker.shutdown().await;
        }
        let _ = fs::remove_file(&self.host_uds_path);
    }

    fn record_audit(&self, outcome: AuditOutcome, detail: String) -> Result<(), RuntimeError> {
        let existing = self.audit_port.records().unwrap_or_default();
        let prev = existing
            .last()
            .map(|r| r.record_sha256.clone())
            .unwrap_or_else(|| AuditRecord::GENESIS_HASH.to_string());
        let seq = existing.len() as u64 + 1;
        let rec = AuditRecord::seal(
            self.tenant_id.clone(),
            seq,
            prev,
            now_ns(),
            "supervisor",
            "connector.lifecycle",
            ToolRiskTier::R0ReadMetadata,
            Vec::new(),
            "supervisor.v1",
            outcome,
            &detail,
        );
        self.audit_port
            .append(rec)
            .map_err(|e| RuntimeError::IoContext(format!("audit append: {e}")))
    }

    async fn start_verified_sandbox(
        &mut self,
        trust_store: &SigningKeyTrustStore,
        downgrade_guard: &mut VersionDowngradeGuard,
        cap_policy: &SupervisorCapabilityPolicy,
    ) -> Result<(), RuntimeError> {
        let t0 = Instant::now();
        // 1. Validate sandbox-exec helper permissions (never world-writable / symlink)
        let sbx_meta = fs::symlink_metadata(&self.sandbox_exec_bin).map_err(|e| {
            RuntimeError::IoContext(format!(
                "lstat sandbox helper `{}`: {e}",
                self.sandbox_exec_bin.display()
            ))
        })?;
        if sbx_meta.file_type().is_symlink() {
            let _ =
                self.fsm
                    .transition(ConnectorState::Rejected, now_ns(), "sandbox helper symlink");
            return Err(RuntimeError::SymlinkDetected(
                self.sandbox_exec_bin.display().to_string(),
            ));
        }
        if sbx_meta.permissions().mode() & 0o002 != 0 {
            let _ = self.fsm.transition(
                ConnectorState::Rejected,
                now_ns(),
                "sandbox helper world writable",
            );
            return Err(RuntimeError::InsecurePathPermissions {
                path: self.sandbox_exec_bin.display().to_string(),
                detail: "sandbox helper is world-writable".into(),
            });
        }

        // 2. TOCTOU-safe verification + sealed memfd pinning
        let pinned = match load_and_verify_pinned(
            &self.spec.connector_binary_path,
            &self.spec.manifest,
            trust_store,
            downgrade_guard,
            cap_policy,
            &self.spec.verify_options,
        ) {
            Ok(p) => p,
            Err(e) => {
                if ConnectorLifecycleFsm::can_transition(self.fsm.state(), ConnectorState::Rejected)
                {
                    let _ = self
                        .fsm
                        .transition(ConnectorState::Rejected, now_ns(), e.to_string());
                }
                let _ = self.record_audit(
                    AuditOutcome::DeniedSafetyInvariant,
                    format!(
                        "connector={} rejected verification: {e}",
                        self.fsm.connector_id()
                    ),
                );
                return Err(e);
            }
        };
        let verify_latency_us = t0.elapsed().as_micros() as u64;

        if self.fsm.state() == ConnectorState::Discovered {
            self.fsm.transition(
                ConnectorState::Verified,
                now_ns(),
                "manifest+binary verified",
            )?;
            self.fsm.transition(
                ConnectorState::Authorized,
                now_ns(),
                "policy+isolation authorized",
            )?;
        }
        self.fsm
            .transition(ConnectorState::Starting, now_ns(), "spawning sandbox")?;

        // 3. Re-evaluate kernel isolation status & approved OT endpoints (fail-closed)
        for ep in &self.spec.approved_ot_endpoints {
            validate_approved_endpoint(ep)?;
        }
        let kcaps = probe_kernel_isolation();
        let enforcement = EnforcementStatus::evaluate(
            self.spec.isolation_mode,
            &kcaps,
            self.spec.approved_ot_endpoints.len(),
        )?;
        self.enforcement = enforcement.clone();

        let bwrap_path = kcaps.bwrap_path.clone().ok_or_else(|| {
            RuntimeError::IsolationUnavailable("`bwrap` binary unavailable".into())
        })?;

        // 4. Create strict 0700 IPC dirs & bridge dir
        let conn_ipc_dir = self.runtime_dir.join("conn");
        let bridge_dir = self.runtime_dir.join("bridge");
        let work_dir = self.runtime_dir.join("work");
        for dir in [&self.runtime_dir, &conn_ipc_dir, &work_dir] {
            fs::create_dir_all(dir)
                .map_err(|e| RuntimeError::IoContext(format!("mkdir `{}`: {e}", dir.display())))?;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
                .map_err(|e| RuntimeError::IoContext(format!("chmod `{}`: {e}", dir.display())))?;
        }
        let _ = fs::remove_file(&self.host_uds_path);

        // 5. Start Host OT Egress Broker ONLY if endpoints authorized
        let (broker_opt, forwarder_specs, allowed_tcp_ports) =
            if self.spec.approved_ot_endpoints.is_empty() {
                (None, Vec::new(), Vec::new())
            } else {
                let (broker, specs) =
                    OtEgressBroker::start(&bridge_dir, &self.spec.approved_ot_endpoints).await?;
                let ports: Vec<u16> = specs.iter().map(|s| s.local_bind_port).collect();
                (Some(broker), specs, ports)
            };
        self.egress_broker = broker_opt;

        // 6. Create delegated cgroup v2 leaf BEFORE launching child
        let cgroup_leaf = if let Some(slice_dir) = kcaps.cgroup_v2_delegated_dir.as_deref() {
            let scope_name = format!(
                "sensifai-{}-{}-{}",
                sanitize_scope(&self.spec.manifest.connector_id),
                unsafe { libc::getpid() },
                now_ns()
            );
            Some(CgroupV2Leaf::create_and_configure(
                slice_dir,
                &scope_name,
                self.spec.manifest.resource_limits.max_memory_mb * 1024 * 1024,
                self.spec.manifest.resource_limits.max_cpu_percent,
                self.spec.manifest.resource_limits.max_pids,
            )?)
        } else {
            if self.spec.isolation_mode == IsolationMode::ProductionMandatory {
                return Err(RuntimeError::IsolationUnavailable(
                    "delegated cgroup v2 slice required under ProductionMandatory".into(),
                ));
            }
            None
        };

        // Open cgroup.procs (O_CLOEXEC) so pre_exec attaches bwrap BEFORE clone(--unshare-pid)
        let cg_procs_file = if let Some(ref cg) = cgroup_leaf {
            Some(
                fs::OpenOptions::new()
                    .write(true)
                    .open(cg.path.join("cgroup.procs"))
                    .map_err(|e| {
                        RuntimeError::IsolationUnavailable(format!(
                            "open `{}/cgroup.procs`: {e}",
                            cg.path.display()
                        ))
                    })?,
            )
        } else {
            None
        };
        let cg_procs_raw = cg_procs_file.as_ref().map(|f| f.as_raw_fd());

        // 7. Build strict minimal environment allowlist & sandbox config sealed memfd
        let sandbox_uds_path = "/run/sensifai-ipc/conn/connector.sock".to_string();
        let mut clean_env = BTreeMap::new();
        clean_env.insert("PATH".into(), "/usr/bin".into());
        clean_env.insert("HOME".into(), "/work".into());
        clean_env.insert("TMPDIR".into(), "/work".into());
        clean_env.insert("SENSIFAI_CONNECTOR_UDS".into(), sandbox_uds_path.clone());
        for (k, v) in &self.spec.extra_env_allowlist {
            clean_env.insert(k.clone(), v.clone());
        }

        let mut ro_paths = vec![
            "/usr".to_string(),
            "/lib".to_string(),
            "/lib64".to_string(),
            "/sensifai/bin".to_string(),
            "/sensifai/etc".to_string(),
            "/proc/self".to_string(),
        ];
        for p in &self.spec.extra_ro_paths {
            ro_paths.push(p.display().to_string());
        }
        let rw_paths = vec![
            "/run/sensifai-ipc/conn".to_string(),
            "/work".to_string(),
            "/dev/null".to_string(),
        ];

        let mut connector_args = vec!["--uds".to_string(), sandbox_uds_path];
        connector_args.extend(self.spec.extra_args.clone());

        let sbx_cfg = SandboxExecConfig {
            connector_exec_path: "/sensifai/bin/connector".to_string(),
            connector_args,
            clean_env,
            landlock_ro_paths: ro_paths,
            landlock_rw_paths: rw_paths,
            allowed_tcp_ports,
            require_net_port_enforcement: self.spec.manifest.runtime_requirements.requires_landlock,
            allow_udp_dns: self.spec.manifest.runtime_requirements.allow_udp_dns,
            max_open_files: self.spec.manifest.resource_limits.max_open_files,
            max_fsize_bytes: 16 * 1024 * 1024,
            ot_forwarders: forwarder_specs,
        };
        let cfg_memfd = seal_config_memfd(&sbx_cfg)?;
        let conn_fd_raw = pinned.sealed_memfd.as_raw_fd();
        let cfg_fd_raw = cfg_memfd.as_raw_fd();

        // 8. Build bwrap args with minimal read-only host libs, namespaces, and zero host secrets
        let mut cmd = Command::new(&bwrap_path);
        cmd.arg("--ro-bind").arg("/usr").arg("/usr");
        for sys_lib in ["/lib", "/lib64"] {
            let p = Path::new(sys_lib);
            if let Ok(m) = fs::symlink_metadata(p) {
                if m.file_type().is_symlink() {
                    if let Ok(target) = fs::read_link(p) {
                        cmd.arg("--symlink").arg(target).arg(sys_lib);
                    }
                } else if m.is_dir() {
                    cmd.arg("--ro-bind").arg(sys_lib).arg(sys_lib);
                }
            }
        }
        for p in &self.spec.extra_ro_paths {
            if p.exists() {
                cmd.arg("--ro-bind").arg(p).arg(p);
            }
        }
        cmd.arg("--dev").arg("/dev");
        cmd.arg("--proc").arg("/proc");
        cmd.arg("--dir").arg("/sensifai");
        cmd.arg("--dir").arg("/sensifai/bin");
        cmd.arg("--dir").arg("/sensifai/etc");
        cmd.arg("--ro-bind")
            .arg(&self.sandbox_exec_bin)
            .arg("/sensifai/bin/sandbox-exec");
        cmd.arg("--perms")
            .arg("0555")
            .arg("--ro-bind-data")
            .arg(conn_fd_raw.to_string())
            .arg("/sensifai/bin/connector");
        cmd.arg("--perms")
            .arg("0444")
            .arg("--ro-bind-data")
            .arg(cfg_fd_raw.to_string())
            .arg("/sensifai/etc/sandbox.json");
        cmd.arg("--dir").arg("/run/sensifai-ipc");
        cmd.arg("--bind")
            .arg(&conn_ipc_dir)
            .arg("/run/sensifai-ipc/conn");
        if self.egress_broker.is_some() {
            cmd.arg("--bind")
                .arg(&bridge_dir)
                .arg("/run/sensifai-ipc/bridge");
        }
        cmd.arg("--bind").arg(&work_dir).arg("/work");
        cmd.arg("--chdir").arg("/work");
        cmd.arg("--unshare-net");
        cmd.arg("--unshare-pid");
        cmd.arg("--unshare-ipc");
        cmd.arg("--unshare-uts");
        cmd.arg("--clearenv");
        cmd.arg("--die-with-parent");
        cmd.arg("--new-session");
        cmd.arg("/sensifai/bin/sandbox-exec");
        cmd.arg("--config").arg("/sensifai/etc/sandbox.json");

        cmd.env_clear();
        cmd.stdin(Stdio::null());
        cmd.stdout(Stdio::piped());
        cmd.stderr(Stdio::piped());

        unsafe {
            cmd.pre_exec(move || {
                // Attach forked process atomically into delegated cgroup BEFORE bwrap clone()
                if let Some(procs_fd) = cg_procs_raw {
                    let mut n = libc::getpid() as u64;
                    let mut rev = [0u8; 24];
                    let mut idx = 0usize;
                    if n == 0 {
                        rev[idx] = b'0';
                        idx += 1;
                    } else {
                        while n > 0 {
                            rev[idx] = b'0' + (n % 10) as u8;
                            n /= 10;
                            idx += 1;
                        }
                    }
                    let mut buf = [0u8; 25];
                    for i in 0..idx {
                        buf[i] = rev[idx - 1 - i];
                    }
                    buf[idx] = b'\n';
                    let written = libc::write(procs_fd, buf.as_ptr().cast(), idx + 1);
                    if written != (idx + 1) as isize {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                // Keep only the 2 sealed memfds open across execve(bwrap); cg_procs_raw stays CLOEXEC.
                for fd in [conn_fd_raw, cfg_fd_raw] {
                    if libc::fcntl(fd, libc::F_SETFD, 0) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                if libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }

        let launch_t0 = Instant::now();
        let child = cmd
            .spawn()
            .map_err(|e| RuntimeError::IoContext(format!("spawn bwrap failed: {e}")))?;
        // Parent drops local file descriptors now inherited cleanly by bwrap
        drop(cg_procs_file);
        drop(pinned);
        drop(cfg_memfd);

        let child_pid = child
            .id()
            .ok_or_else(|| RuntimeError::IoContext("spawned sandbox missing PID".into()))?;

        self.child = Some(child);
        self.child_pid = Some(child_pid);
        self.cgroup = cgroup_leaf;

        // 9. Wait for hardened UDS socket within startup_timeout_ms & enforce SO_PEERCRED + Handshake
        let startup_deadline = Instant::now()
            + Duration::from_millis(self.spec.manifest.resource_limits.startup_timeout_ms);
        let req_timeout =
            Duration::from_millis(self.spec.manifest.resource_limits.request_timeout_ms);
        let max_msg_bytes = self.spec.manifest.resource_limits.max_grpc_message_bytes;
        let expected_uid = unsafe { libc::geteuid() };
        let expected_gid = unsafe { libc::getegid() };

        let mut connected_client: Option<HardenedUdsClient> = None;
        while Instant::now() < startup_deadline {
            if let Some(exit_status) = self.poll_process_status()? {
                let mut stderr_tail = String::new();
                if let Some(mut c) = self.child.take()
                    && let Some(mut err) = c.stderr.take()
                {
                    use tokio::io::AsyncReadExt;
                    let _ = err.read_to_string(&mut stderr_tail).await;
                }
                return Err(RuntimeError::IpcFailed(format!(
                    "sandbox exited before handshake ({exit_status}): {stderr_tail}"
                )));
            }
            if self.host_uds_path.exists() {
                // Enforce 0600 even if sandbox library default umask left 0755/0666 on socket
                if let Ok(meta) = fs::symlink_metadata(&self.host_uds_path)
                    && !meta.file_type().is_symlink()
                    && meta.permissions().mode() & 0o077 != 0
                {
                    let _ =
                        fs::set_permissions(&self.host_uds_path, fs::Permissions::from_mode(0o600));
                }
                if let Ok(c) = HardenedUdsClient::connect(
                    &self.host_uds_path,
                    expected_uid,
                    expected_gid,
                    Some(child_pid),
                    max_msg_bytes,
                    Duration::from_millis(500),
                    req_timeout,
                )
                .await
                {
                    connected_client = Some(c);
                    break;
                }
            }
            sleep(Duration::from_millis(10)).await;
        }

        let mut client = connected_client.ok_or_else(|| {
            RuntimeError::Timeout(format!(
                "connector `{}` failed to bind UDS within {}ms",
                self.fsm.connector_id(),
                self.spec.manifest.resource_limits.startup_timeout_ms
            ))
        })?;

        let (_, _) = client
            .handshake_and_enforce(
                &self.spec.verify_options.gateway_version.to_string(),
                &self.spec.manifest,
                &self.policy,
            )
            .await
            .map_err(|e| {
                RuntimeError::IpcFailed(format!("live handshake verification failed: {e}"))
            })?;

        let launch_latency_us = launch_t0.elapsed().as_micros() as u64;
        let peer_cred = client.peer_cred.clone();
        let mem_cur = self.cgroup_memory_current();
        self.client = Some(client);
        self.metrics = Some(RuntimeMetricsSnapshot {
            verify_latency_us,
            launch_latency_us,
            cgroup_memory_bytes: mem_cur,
            peer_cred,
            enforcement,
        });

        self.fsm
            .transition(ConnectorState::Running, now_ns(), "handshake verified")?;
        let _ = self.record_audit(
            AuditOutcome::Allowed,
            format!(
                "connector={} state=Running verify_us={verify_latency_us} launch_us={launch_latency_us}",
                self.fsm.connector_id()
            ),
        );
        Ok(())
    }
}

/// Top-level Supervisor entry building, verifying, launching, and tracking connectors.
pub struct ConnectorSupervisor {
    pub trust_store: SigningKeyTrustStore,
    pub downgrade_guard: VersionDowngradeGuard,
    pub capability_policy: SupervisorCapabilityPolicy,
    pub runtime_root: PathBuf,
    pub sandbox_exec_bin: PathBuf,
    pub audit_port: Arc<dyn AuditPort>,
    pub tenant_id: TenantId,
}

impl ConnectorSupervisor {
    pub fn new(
        trust_store: SigningKeyTrustStore,
        capability_policy: SupervisorCapabilityPolicy,
        runtime_root: impl AsRef<Path>,
        sandbox_exec_bin: impl AsRef<Path>,
        audit_port: Arc<dyn AuditPort>,
        tenant_id: TenantId,
    ) -> Result<Self, RuntimeError> {
        let root = runtime_root.as_ref().to_path_buf();
        fs::create_dir_all(&root).map_err(|e| {
            RuntimeError::IoContext(format!(
                "create supervisor runtime root `{}`: {e}",
                root.display()
            ))
        })?;
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700))
            .map_err(|e| RuntimeError::IoContext(format!("chmod supervisor runtime root: {e}")))?;
        Ok(Self {
            trust_store,
            downgrade_guard: VersionDowngradeGuard::new(),
            capability_policy,
            runtime_root: root,
            sandbox_exec_bin: sandbox_exec_bin.as_ref().to_path_buf(),
            audit_port,
            tenant_id,
        })
    }

    pub async fn launch(
        &mut self,
        instance_id: &str,
        spec: ConnectorLaunchSpec,
    ) -> Result<SupervisedConnector, RuntimeError> {
        if instance_id.contains("..") || instance_id.contains('/') || instance_id.trim().is_empty()
        {
            return Err(RuntimeError::InsecurePathPermissions {
                path: instance_id.to_string(),
                detail: "invalid instance_id".into(),
            });
        }
        let policy = self
            .capability_policy
            .check_manifest(&spec.manifest)
            .cloned()?;
        let runtime_dir = self.runtime_root.join(instance_id);
        let host_uds_path = runtime_dir.join("conn/connector.sock");
        let kcaps = probe_kernel_isolation();
        let initial_enf = EnforcementStatus::evaluate(
            spec.isolation_mode,
            &kcaps,
            spec.approved_ot_endpoints.len(),
        )?;

        let mut supervised = SupervisedConnector {
            fsm: ConnectorLifecycleFsm::new(&spec.manifest.connector_id),
            spec,
            policy,
            enforcement: initial_enf,
            client: None,
            metrics: None,
            child: None,
            child_pid: None,
            cgroup: None,
            egress_broker: None,
            runtime_dir,
            host_uds_path,
            sandbox_exec_bin: self.sandbox_exec_bin.clone(),
            audit_port: Arc::clone(&self.audit_port),
            tenant_id: self.tenant_id.clone(),
        };

        if let Err(e) = supervised
            .start_verified_sandbox(
                &self.trust_store,
                &mut self.downgrade_guard,
                &self.capability_policy,
            )
            .await
        {
            supervised.cleanup_child_and_ipc().await;
            return Err(e);
        }
        Ok(supervised)
    }

    /// Re-launches an already stopped (`clear_quarantine` / `stop`) connector cleanly.
    pub async fn relaunch(
        &mut self,
        supervised: &mut SupervisedConnector,
    ) -> Result<(), RuntimeError> {
        if supervised.state() == ConnectorState::Quarantined {
            return Err(RuntimeError::ConnectorQuarantined(
                supervised.fsm().connector_id().to_string(),
            ));
        }
        supervised
            .start_verified_sandbox(
                &self.trust_store,
                &mut self.downgrade_guard,
                &self.capability_policy,
            )
            .await
    }
}

fn sanitize_scope(id: &str) -> String {
    id.chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect()
}

fn now_ns() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0)
}
