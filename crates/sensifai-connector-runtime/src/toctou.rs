//! TOCTOU-safe connector binary discovery, permission validation, open-descriptor
//! digest verification, and sealed memfd pinning (Stage 03 §3).

use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

use semver::Version;
use sensifai_connector_proto::{
    SignedConnectorPackageManifest, SigningKeyTrustStore, SupervisorCapabilityPolicy,
    VerificationContext, VerifiedManifestReceipt, VersionDowngradeGuard,
    verify_signed_package_manifest,
};

use crate::RuntimeError;

/// Cap verifiable connector ELF size at 128 MiB to prevent verification memory DoS.
const MAX_CONNECTOR_BINARY_BYTES: usize = 128 * 1024 * 1024;

#[derive(Debug)]
pub struct PinnedExecutable {
    pub manifest: SignedConnectorPackageManifest,
    pub receipt: VerifiedManifestReceipt,
    pub sealed_memfd: OwnedFd,
    pub verified_size: usize,
    pub source_path: PathBuf,
}

#[derive(Debug, Clone)]
pub struct BinaryVerifyOptions {
    /// If set, every path component strictly beneath `trusted_root` up to the binary
    /// is checked for symlink substitution and writable group/other permissions.
    pub trusted_root: Option<PathBuf>,
    /// Reject executables whose owner-exec bit is absent (mandatory in production).
    pub require_exec_bit: bool,
    pub gateway_version: Version,
    pub target_platform: String,
    pub target_arch: String,
    pub now_unix: i64,
}

impl Default for BinaryVerifyOptions {
    fn default() -> Self {
        Self {
            trusted_root: None,
            require_exec_bit: true,
            gateway_version: Version::parse("0.1.0-alpha.1").expect("valid semver"),
            target_platform: std::env::consts::OS.to_string(),
            target_arch: std::env::consts::ARCH.to_string(),
            now_unix: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0),
        }
    }
}

fn check_owner_and_non_writable(path: &Path, meta: &std::fs::Metadata) -> Result<(), RuntimeError> {
    let euid = unsafe { libc::geteuid() };
    let owner = meta.uid();
    if owner != euid && owner != 0 {
        return Err(RuntimeError::InsecurePathPermissions {
            path: path.display().to_string(),
            detail: format!("untrusted owner uid {owner} (expected 0 or {euid})"),
        });
    }
    let mode = meta.permissions().mode();
    if mode & 0o022 != 0 {
        return Err(RuntimeError::InsecurePathPermissions {
            path: path.display().to_string(),
            detail: format!("group/world writable mode {mode:#o} is forbidden"),
        });
    }
    Ok(())
}

fn validate_path_before_open(path: &Path, trusted_root: Option<&Path>) -> Result<(), RuntimeError> {
    if !path.is_absolute() {
        return Err(RuntimeError::InsecurePathPermissions {
            path: path.display().to_string(),
            detail: "binary path must be absolute".into(),
        });
    }
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(RuntimeError::InsecurePathPermissions {
                path: path.display().to_string(),
                detail: "path traversal `..` is forbidden".into(),
            });
        }
    }

    let parent = path
        .parent()
        .ok_or_else(|| RuntimeError::InsecurePathPermissions {
            path: path.display().to_string(),
            detail: "binary path has no parent directory".into(),
        })?;

    // Check immediate staging parent directory via lstat (no symlink following)
    let parent_meta = std::fs::symlink_metadata(parent).map_err(|e| {
        RuntimeError::IoContext(format!("lstat parent `{}` failed: {e}", parent.display()))
    })?;
    if parent_meta.file_type().is_symlink() {
        return Err(RuntimeError::SymlinkDetected(parent.display().to_string()));
    }
    if !parent_meta.is_dir() {
        return Err(RuntimeError::InsecurePathPermissions {
            path: parent.display().to_string(),
            detail: "parent is not a directory".into(),
        });
    }
    check_owner_and_non_writable(parent, &parent_meta)?;

    if let Some(root) = trusted_root {
        let rel = path
            .strip_prefix(root)
            .map_err(|_| RuntimeError::InsecurePathPermissions {
                path: path.display().to_string(),
                detail: format!("binary outside trusted root `{}`", root.display()),
            })?;
        let root_meta = std::fs::symlink_metadata(root).map_err(|e| {
            RuntimeError::IoContext(format!("lstat root `{}` failed: {e}", root.display()))
        })?;
        if root_meta.file_type().is_symlink() {
            return Err(RuntimeError::SymlinkDetected(root.display().to_string()));
        }
        check_owner_and_non_writable(root, &root_meta)?;

        let mut cursor = root.to_path_buf();
        for comp in rel.components() {
            cursor.push(comp);
            let meta = std::fs::symlink_metadata(&cursor).map_err(|e| {
                RuntimeError::IoContext(format!("lstat `{}` failed: {e}", cursor.display()))
            })?;
            if meta.file_type().is_symlink() {
                return Err(RuntimeError::SymlinkDetected(cursor.display().to_string()));
            }
            check_owner_and_non_writable(&cursor, &meta)?;
        }
    } else {
        // Always check binary path itself with lstat prior to open
        let bin_lstat = std::fs::symlink_metadata(path).map_err(|e| {
            RuntimeError::IoContext(format!("lstat binary `{}` failed: {e}", path.display()))
        })?;
        if bin_lstat.file_type().is_symlink() {
            return Err(RuntimeError::SymlinkDetected(path.display().to_string()));
        }
    }

    Ok(())
}

/// Atomically opens the binary with `O_NOFOLLOW`, validates `fstat` ownership/permissions,
/// verifies the signed v2 manifest + capability allowlist + downgrade floor against the
/// exact bytes read from that open descriptor, and pins the verified bytes into an
/// immutable sealed `memfd` (`F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL`).
pub fn load_and_verify_pinned(
    binary_path: &Path,
    manifest: &SignedConnectorPackageManifest,
    trust_store: &SigningKeyTrustStore,
    downgrade_guard: &mut VersionDowngradeGuard,
    policy: &SupervisorCapabilityPolicy,
    opts: &BinaryVerifyOptions,
) -> Result<PinnedExecutable, RuntimeError> {
    validate_path_before_open(binary_path, opts.trusted_root.as_deref())?;

    let mut file: File = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(binary_path)
        .map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP) {
                RuntimeError::SymlinkDetected(binary_path.display().to_string())
            } else {
                RuntimeError::IoContext(format!(
                    "open(O_RDONLY|O_NOFOLLOW) `{}` failed: {e}",
                    binary_path.display()
                ))
            }
        })?;

    let meta = file.metadata().map_err(|e| {
        RuntimeError::IoContext(format!("fstat `{}` failed: {e}", binary_path.display()))
    })?;
    if !meta.is_file() {
        return Err(RuntimeError::InsecurePathPermissions {
            path: binary_path.display().to_string(),
            detail: "target descriptor is not a regular file".into(),
        });
    }
    check_owner_and_non_writable(binary_path, &meta)?;
    if opts.require_exec_bit && (meta.permissions().mode() & 0o111 == 0) {
        return Err(RuntimeError::InsecurePathPermissions {
            path: binary_path.display().to_string(),
            detail: "connector executable bit is not set".into(),
        });
    }

    let size_u64 = meta.len();
    if size_u64 == 0 || size_u64 as usize > MAX_CONNECTOR_BINARY_BYTES {
        return Err(RuntimeError::InsecurePathPermissions {
            path: binary_path.display().to_string(),
            detail: format!("connector binary size {size_u64} out of safe bounds"),
        });
    }

    let mut buf = Vec::with_capacity(size_u64 as usize);
    std::io::Read::by_ref(&mut file)
        .take((MAX_CONNECTOR_BINARY_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| RuntimeError::IoContext(format!("read verified descriptor failed: {e}")))?;
    if buf.len() > MAX_CONNECTOR_BINARY_BYTES {
        return Err(RuntimeError::InsecurePathPermissions {
            path: binary_path.display().to_string(),
            detail: "binary grew past verification limit during read".into(),
        });
    }

    let ctx = VerificationContext {
        gateway_version: &opts.gateway_version,
        target_platform: &opts.target_platform,
        target_arch: &opts.target_arch,
        now_unix: opts.now_unix,
    };
    let receipt =
        verify_signed_package_manifest(manifest, &buf, trust_store, downgrade_guard, policy, &ctx)?;

    // Copy verified bytes into sealed anonymous memfd so disk mutation post-verify cannot alter execution.
    let memfd_name = CString::new(format!("sensifai-{}", manifest.connector_id))
        .unwrap_or_else(|_| CString::new("sensifai-conn").expect("valid cstr"));
    let raw_fd = unsafe { libc::memfd_create(memfd_name.as_ptr(), libc::MFD_ALLOW_SEALING) };
    if raw_fd < 0 {
        return Err(RuntimeError::IoContext(format!(
            "memfd_create failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let sealed_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    {
        let mut mem_file =
            std::mem::ManuallyDrop::new(unsafe { File::from_raw_fd(sealed_fd.as_raw_fd()) });
        mem_file
            .write_all(&buf)
            .and_then(|_| mem_file.seek(SeekFrom::Start(0)).map(|_| ()))
            .map_err(|e| RuntimeError::IoContext(format!("memfd write/seek failed: {e}")))?;
    }

    let seals = libc::F_SEAL_WRITE | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;
    let seal_rc = unsafe { libc::fcntl(sealed_fd.as_raw_fd(), libc::F_ADD_SEALS, seals) };
    if seal_rc != 0 {
        return Err(RuntimeError::IoContext(format!(
            "fcntl(F_ADD_SEALS) failed: {}",
            std::io::Error::last_os_error()
        )));
    }

    Ok(PinnedExecutable {
        manifest: manifest.clone(),
        receipt,
        sealed_memfd: sealed_fd,
        verified_size: buf.len(),
        source_path: binary_path.to_path_buf(),
    })
}
