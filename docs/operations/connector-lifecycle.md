# Operations: Connector Lifecycle, Crash Recovery & Quarantine Runbook

Implemented in [state_machine.rs](/crates/sensifai-connector-runtime/src/state_machine.rs) and [supervisor.rs](/crates/sensifai-connector-runtime/src/supervisor.rs).

## 1. Explicit 11-State FSM

```
Discovered -> Verified -> Authorized -> Starting -> Running <-> Unhealthy
    |            |            |             |           |           |
    +------------+------------+-------------+           v           v
                 |                          |        Stopping -> Stopped
                 v                          +------> Crashed <------+
              Rejected                                  |
                                                        v (attempts > max)
                                                   Quarantined -> Stopped (operator clear only)
```

Every transition validates against `ConnectorLifecycleFsm::can_transition`, appends an immutable `StateTransitionRecord` (from, to, timestamp_ns, reason), and emits a hash-chained `AuditRecord` into `AuditPort`.

## 2. Health Monitoring & Termination

- **Startup Bound:** Connector must bind its `0600` UDS socket and complete read-only `Handshake` within `startup_timeout_ms`. Premature exit transitions to `Crashed`.
- **Health Checks:** `SupervisedConnector::check_health()` calls `try_wait()` first (capturing unexpected exits immediately as `Crashed`), then invokes bounded `HealthCheck` RPC (`SERVING -> Running`, `DEGRADED/NOT_SERVING -> Unhealthy`).
- **Ordered Shutdown (`stop`):**
  1. Transition to `Stopping` and send `SIGTERM` to the entire sandbox process group (`kill(-(pid), SIGTERM)`).
  2. Wait up to `shutdown_timeout_ms`.
  3. On timeout (e.g., blocked or signal-trapped process), escalate to `SIGKILL` on `-pid`, `child.kill()`, atomic `cgroup.kill`, and cleanup broker sockets + UDS files.

## 3. Crash-Loop Quarantine & Operator Recovery

1. Unexpected exits increment `restart_attempts` and trigger capped exponential backoff (`base_backoff_ms * 2^(attempt-1)` capped at `max_backoff_ms`) followed by fresh TOCTOU re-verification and sandbox launch.
2. Once `restart_attempts > max_restarts_before_quarantine`, the supervisor transitions the instance to `Quarantined` and refuses all automated restarts (`RuntimeError::ConnectorQuarantined`).
3. To recover a quarantined connector, operators inspect audit logs (`AuditPort::records()`), remediate root cause or deploy a patched signed package, invoke `SupervisedConnector::clear_quarantine(reason)` (`Quarantined -> Stopped`), and explicitly `relaunch`.
