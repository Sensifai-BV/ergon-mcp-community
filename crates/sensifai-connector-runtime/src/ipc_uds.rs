//! Hardened Unix Domain Socket (UDS) gRPC transport, `SO_PEERCRED` identity verification,
//! bounded Tonic limits, and peer socket hygiene checks (Stage 03 §7).

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::time::Duration;

use hyper_util::rt::TokioIo;
use sensifai_connector_proto::{
    AuthorizedConnectorPolicy, CONTRACT_VERSION_V1, SignedConnectorPackageManifest,
    pb::{
        self, BrowseRequest, BrowseResponse, DiagnoseRequest, DiagnoseResponse, HandshakeRequest,
        HandshakeResponse, HealthCheckRequest, HealthCheckResponse, ReadBatchRequest,
        ReadBatchResponse, industrial_connector_client::IndustrialConnectorClient,
    },
    verify_live_handshake_against_policy,
};
use sensifai_domain::CapabilityFlags;
use tokio::net::UnixStream;
use tonic::transport::{Channel, Endpoint, Uri};
use tower::service_fn;

use crate::RuntimeError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPeerCred {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
}

/// Validates UDS parent directory and socket inode ownership/permissions without following symlinks.
pub fn validate_uds_socket_security(
    socket_path: &Path,
    expected_uid: u32,
) -> Result<(), RuntimeError> {
    if !socket_path.is_absolute() || socket_path.to_string_lossy().contains("..") {
        return Err(RuntimeError::InsecurePathPermissions {
            path: socket_path.display().to_string(),
            detail: "UDS socket path must be absolute without `..`".into(),
        });
    }
    let parent = socket_path
        .parent()
        .ok_or_else(|| RuntimeError::InsecurePathPermissions {
            path: socket_path.display().to_string(),
            detail: "UDS socket missing parent dir".into(),
        })?;
    let pmeta = fs::symlink_metadata(parent).map_err(|e| {
        RuntimeError::IoContext(format!("lstat UDS dir `{}`: {e}", parent.display()))
    })?;
    if pmeta.file_type().is_symlink() {
        return Err(RuntimeError::SymlinkDetected(parent.display().to_string()));
    }
    if pmeta.uid() != expected_uid && pmeta.uid() != 0 {
        return Err(RuntimeError::PeerVerificationFailed(format!(
            "UDS dir `{}` owned by uid {} (expected {})",
            parent.display(),
            pmeta.uid(),
            expected_uid
        )));
    }
    if pmeta.permissions().mode() & 0o077 != 0 {
        return Err(RuntimeError::InsecurePathPermissions {
            path: parent.display().to_string(),
            detail: format!(
                "UDS dir permissions `{:#o}` must deny group/other (`0700`)",
                pmeta.permissions().mode()
            ),
        });
    }

    let smeta = fs::symlink_metadata(socket_path).map_err(|e| {
        RuntimeError::IoContext(format!("lstat UDS `{}`: {e}", socket_path.display()))
    })?;
    if smeta.file_type().is_symlink() {
        return Err(RuntimeError::SymlinkDetected(
            socket_path.display().to_string(),
        ));
    }
    use std::os::unix::fs::FileTypeExt;
    if !smeta.file_type().is_socket() {
        return Err(RuntimeError::PeerVerificationFailed(format!(
            "`{}` is not a Unix domain socket",
            socket_path.display()
        )));
    }
    if smeta.uid() != expected_uid {
        return Err(RuntimeError::PeerVerificationFailed(format!(
            "UDS `{}` owner uid {} != expected {}",
            socket_path.display(),
            smeta.uid(),
            expected_uid
        )));
    }
    if smeta.permissions().mode() & 0o077 != 0 {
        return Err(RuntimeError::InsecurePathPermissions {
            path: socket_path.display().to_string(),
            detail: format!(
                "UDS socket mode `{:#o}` must deny group/other (`0600`)",
                smeta.permissions().mode()
            ),
        });
    }
    Ok(())
}

/// Inspects kernel `SO_PEERCRED` on an active `UnixStream` and enforces exact UID/GID
/// plus optional PID ancestry verification via `/proc/<pid>/stat`.
pub fn verify_stream_peer_cred(
    stream: &UnixStream,
    expected_uid: u32,
    expected_gid: u32,
    expected_ancestor_pid: Option<u32>,
) -> Result<VerifiedPeerCred, RuntimeError> {
    let cred = stream.peer_cred().map_err(|e| {
        RuntimeError::PeerVerificationFailed(format!("getsockopt(SO_PEERCRED) failed: {e}"))
    })?;
    if cred.uid() != expected_uid || cred.gid() != expected_gid {
        return Err(RuntimeError::PeerVerificationFailed(format!(
            "UDS SO_PEERCRED mismatch: got uid={}, gid={}, expected uid={}, gid={}",
            cred.uid(),
            cred.gid(),
            expected_uid,
            expected_gid
        )));
    }
    let peer_pid = cred.pid().ok_or_else(|| {
        RuntimeError::PeerVerificationFailed("SO_PEERCRED did not yield peer PID".into())
    })?;
    if let Some(root_pid) = expected_ancestor_pid
        && !is_pid_same_or_descendant(peer_pid as u32, root_pid)
    {
        return Err(RuntimeError::PeerVerificationFailed(format!(
            "UDS peer pid {peer_pid} is NOT inside supervised sandbox tree rooted at pid {root_pid}"
        )));
    }
    Ok(VerifiedPeerCred {
        pid: peer_pid,
        uid: cred.uid(),
        gid: cred.gid(),
    })
}

fn is_pid_same_or_descendant(pid: u32, ancestor_pid: u32) -> bool {
    let mut cur = pid;
    for _ in 0..32 {
        if cur == ancestor_pid {
            return true;
        }
        if cur <= 1 {
            return false;
        }
        let Ok(stat) = fs::read_to_string(format!("/proc/{cur}/stat")) else {
            return false;
        };
        // Field 4 after comm `(name)`: find closing `)` first
        let Some(rparen) = stat.rfind(')') else {
            return false;
        };
        let rest = &stat[rparen + 1..];
        let mut fields = rest.split_whitespace();
        let _state = fields.next();
        let Some(ppid_str) = fields.next() else {
            return false;
        };
        let Ok(ppid) = ppid_str.parse::<u32>() else {
            return false;
        };
        if ppid == cur {
            return false;
        }
        cur = ppid;
    }
    false
}

/// Hardened UDS gRPC connector client with enforced peer credential verification,
/// bounded message caps, and request deadlines.
#[derive(Debug, Clone)]
pub struct HardenedUdsClient {
    client: IndustrialConnectorClient<Channel>,
    pub peer_cred: VerifiedPeerCred,
    pub request_timeout: Duration,
}

impl HardenedUdsClient {
    pub async fn connect(
        socket_path: &Path,
        expected_uid: u32,
        expected_gid: u32,
        expected_ancestor_pid: Option<u32>,
        max_message_bytes: usize,
        connect_timeout: Duration,
        request_timeout: Duration,
    ) -> Result<Self, RuntimeError> {
        validate_uds_socket_security(socket_path, expected_uid)?;

        // Perform explicit peer_cred probe on initial connection before creating Tonic pool.
        let probe_stream = tokio::time::timeout(connect_timeout, UnixStream::connect(socket_path))
            .await
            .map_err(|_| RuntimeError::Timeout("UDS initial connect timed out".into()))?
            .map_err(|e| RuntimeError::IpcFailed(format!("UDS connect failed: {e}")))?;
        let peer_cred = verify_stream_peer_cred(
            &probe_stream,
            expected_uid,
            expected_gid,
            expected_ancestor_pid,
        )?;
        drop(probe_stream);

        let sock_owned = socket_path.to_path_buf();
        let expected_pid = peer_cred.pid as u32;
        let endpoint = Endpoint::try_from("http://[::]:50051")
            .map_err(|e| RuntimeError::IpcFailed(e.to_string()))?
            .connect_timeout(connect_timeout)
            .timeout(request_timeout);

        let channel = endpoint
            .connect_with_connector(service_fn(move |_: Uri| {
                let p = sock_owned.clone();
                async move {
                    let s = UnixStream::connect(&p).await?;
                    // Re-verify peer credentials on every channel reconnect!
                    verify_stream_peer_cred(&s, expected_uid, expected_gid, Some(expected_pid))
                        .map_err(|err| {
                            std::io::Error::new(
                                std::io::ErrorKind::PermissionDenied,
                                err.to_string(),
                            )
                        })?;
                    Ok::<_, std::io::Error>(TokioIo::new(s))
                }
            }))
            .await
            .map_err(|e| RuntimeError::IpcFailed(format!("tonic UDS connect error: {e}")))?;

        let client = IndustrialConnectorClient::new(channel)
            .max_decoding_message_size(max_message_bytes)
            .max_encoding_message_size(max_message_bytes);

        Ok(Self {
            client,
            peer_cred,
            request_timeout,
        })
    }

    pub async fn handshake_and_enforce(
        &mut self,
        gateway_version: &str,
        manifest: &SignedConnectorPackageManifest,
        policy: &AuthorizedConnectorPolicy,
    ) -> Result<(HandshakeResponse, CapabilityFlags), RuntimeError> {
        let mut req = tonic::Request::new(HandshakeRequest {
            gateway_version: gateway_version.to_string(),
            require_read_only: true,
            expected_contract_version: CONTRACT_VERSION_V1.to_string(),
        });
        req.set_timeout(self.request_timeout);
        let resp = self
            .client
            .handshake(req)
            .await
            .map_err(|e| RuntimeError::IpcFailed(format!("Handshake RPC failed: {e}")))?
            .into_inner();
        let verified_caps = verify_live_handshake_against_policy(&resp, manifest, policy)?;
        Ok((resp, verified_caps))
    }

    pub async fn health_check(&mut self) -> Result<HealthCheckResponse, RuntimeError> {
        let mut req = tonic::Request::new(HealthCheckRequest {});
        req.set_timeout(self.request_timeout);
        self.client
            .health_check(req)
            .await
            .map(|r| r.into_inner())
            .map_err(|e| RuntimeError::IpcFailed(format!("HealthCheck RPC failed: {e}")))
    }

    pub async fn diagnose(&mut self, source_id: &str) -> Result<DiagnoseResponse, RuntimeError> {
        let mut req = tonic::Request::new(DiagnoseRequest {
            source_id: source_id.to_string(),
        });
        req.set_timeout(self.request_timeout);
        self.client
            .diagnose_connection(req)
            .await
            .map(|r| r.into_inner())
            .map_err(|e| RuntimeError::IpcFailed(format!("DiagnoseConnection RPC failed: {e}")))
    }

    pub async fn browse(
        &mut self,
        source_id: &str,
        root_node_id: &str,
        max_depth: u32,
        page_size: u32,
    ) -> Result<BrowseResponse, RuntimeError> {
        let mut req = tonic::Request::new(BrowseRequest {
            source_id: source_id.to_string(),
            root_node_id: root_node_id.to_string(),
            max_depth,
            page_size,
            cursor: String::new(),
        });
        req.set_timeout(self.request_timeout);
        self.client
            .browse(req)
            .await
            .map(|r| r.into_inner())
            .map_err(|e| RuntimeError::IpcFailed(format!("Browse RPC failed: {e}")))
    }

    pub async fn read_batch(
        &mut self,
        source_id: &str,
        point_ids: Vec<String>,
    ) -> Result<ReadBatchResponse, RuntimeError> {
        let mut req = tonic::Request::new(ReadBatchRequest {
            source_id: source_id.to_string(),
            point_ids,
        });
        req.set_timeout(self.request_timeout);
        self.client
            .read_batch(req)
            .await
            .map(|r| r.into_inner())
            .map_err(|e| RuntimeError::IpcFailed(format!("ReadBatch RPC failed: {e}")))
    }

    /// Raw tonic unary request helper used to confirm unrecognized/forbidden RPC paths
    /// fail cleanly with UNIMPLEMENTED/INVALID_ARGUMENT rather than slipping through.
    pub fn inner_client_mut(&mut self) -> &mut IndustrialConnectorClient<Channel> {
        &mut self.client
    }
}

/// Validates UDS server-side peer connection UID & socket security (`0600`).
pub fn enforce_uds_server_peer_same_uid(
    stream: &UnixStream,
    expected_uid: u32,
) -> Result<VerifiedPeerCred, RuntimeError> {
    let expected_gid = unsafe { libc::getgid() };
    verify_stream_peer_cred(stream, expected_uid, expected_gid, None)
}

/// Helper converting `pb::DataQuality` constants concisely.
pub fn is_pb_quality_good(q: Option<&pb::DataQuality>) -> bool {
    q.is_some_and(|dq| dq.status == pb::data_quality::Status::Good as i32)
}
