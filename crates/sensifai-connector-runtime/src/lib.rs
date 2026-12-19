//! Stage 03 native Linux connector process supervisor, TOCTOU-safe binary verification,
//! kernel isolation primitives (namespaces, cgroups v2, Landlock, Seccomp-BPF, RLIMITs),
//! host OT egress broker, and hardened gRPC over UDS transport.

pub mod adapter;
pub mod egress_guard;
pub mod error;
pub mod ipc_uds;
pub mod linux_abi;
pub mod sandbox;
pub mod state_machine;
pub mod supervisor;
pub mod toctou;

pub use adapter::SupervisedUdsConnectorAdapter;
pub use egress_guard::{BrokerCounters, BrokerLimits, ProtocolGuard};
pub use error::RuntimeError;
pub use ipc_uds::{
    HardenedUdsClient, VerifiedPeerCred, enforce_uds_server_peer_same_uid,
    validate_uds_socket_security, verify_stream_peer_cred,
};
pub use linux_abi::{CgroupV2Leaf, KernelCapabilities, probe_kernel_isolation};
pub use sandbox::{
    ApprovedOtEndpoint, EnforcementStatus, IsolationMode, NetworkIsolationBackend, OtEgressBroker,
    PrivilegedNetNsNftablesSpec, SandboxExecConfig, SandboxForwarderSpec,
    validate_approved_endpoint,
};
pub use state_machine::{ConnectorLifecycleFsm, ConnectorState, StateTransitionRecord};
pub use supervisor::{
    ConnectorLaunchSpec, ConnectorSupervisor, RestartPolicy, RuntimeMetricsSnapshot,
    SupervisedConnector,
};
pub use toctou::{BinaryVerifyOptions, PinnedExecutable, load_and_verify_pinned};
