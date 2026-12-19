# Architecture: Signed Connector Manifest & Binary Verification

Implemented in [manifest.rs](/crates/sensifai-connector-proto/src/manifest.rs) and [toctou.rs](/crates/sensifai-connector-runtime/src/toctou.rs).

## 1. Schema v2 (`sensifai.manifest.v2`)

`SignedConnectorPackageManifest` captures all Stage 03 required metadata:

- **Identity & Versioning:** `manifest_schema_version` (`"sensifai.manifest.v2"`), `connector_id`, `connector_version` (SemVer), `platform`, `arch`.
- **Integrity & Signing:** `binary_sha256` (64 hex chars), `key_id`, `signing_algorithm` (`"ed25519"` only), `ed25519_signature_hex`, `created_at_unix`, `expires_at_unix`.
- **Contract Compatibility:** `contract_version` (`"sensifai.connector.v1"`), `gateway_compat_range` (`semver::VersionReq`).
- **Structural Read-Only Capabilities:** `capabilities: CapabilityFlags` (`supports_controlled_write` MUST remain `false`).
- **Resource & Runtime Bounds:** `resource_limits` (`max_memory_mb`, `max_cpu_percent`, `max_pids`, `max_open_files`, `startup_timeout_ms`, `shutdown_timeout_ms`, `request_timeout_ms`, `max_grpc_message_bytes`), `runtime_requirements` (`requires_netns`, `requires_landlock`, `requires_seccomp`, `allow_udp_dns`, `required_read_paths`), and `package_metadata` (`protocol_family`, `spdx_license`, `publisher`, `build_timestamp_unix`).

## 2. Canonical Serialization

`SignedConnectorPackageManifest::canonical_signing_bytes()` serializes all signed fields using a fixed-field canonical struct (`serde_json::to_vec` without hash maps) prefixed with domain separator `b"sensifai.connector.manifest.v2\0"`. Modifying any single manifest field—including `expires_at_unix`, `key_id`, `resource_limits`, or `capabilities`—invalidates `VerifyingKey::verify_strict`.

## 3. Trust Store, Key Rotation, Revocation, and Downgrade Protection

- **`SigningKeyTrustStore`:** Supports `TrustedKeyState::Active`, `TrustedKeyState::GraceRotated { retired_at_unix }`, and `TrustedKeyState::Revoked { revoked_at_unix, reason }`.
  - Unknown `key_id` -> `UnknownSigningKey`.
  - Revoked key -> `RevokedSigningKey`.
  - Expired key, past grace window, or expired manifest (`now_unix > expires_at_unix`) -> `ExpiredSigningKey` / `ExpiredManifest`.
- **`VersionDowngradeGuard`:** Records highest authorized SemVer per `connector_id` and rejects any older version (`DowngradeRejected`).
- **`SupervisorCapabilityPolicy`:** Independent supervisor allowlist per `connector_id` enforcing protocol-family allowlists, `CapabilityFlags` upper bounds, `allow_udp_dns == false` unless policy-approved, and strict resource limit ceilings (`max_memory_mb`, `max_cpu_percent`, `max_pids`, `max_open_files`, `max_grpc_message_bytes`). Even a validly signed manifest cannot escalate privileges or resource budgets.

## 4. TOCTOU Mitigation Pipeline

1. **Path & Parent Permission Checks:** Reject relative paths, `..` traversal, symlink path components (`lstat` via `symlink_metadata`), untrusted owners (`uid != euid && uid != 0`), or group/world-writable directories/files (`mode & 0o022 != 0`). When `trusted_root` is configured, every ancestor component under `trusted_root` is checked.
2. **Atomic Open (`O_NOFOLLOW`):** Opens target using `O_RDONLY | O_NOFOLLOW | O_CLOEXEC` (returns `SymlinkDetected` on `ELOOP`), runs `fstat()` on the open descriptor verifying regular file + safe permissions + exec bit, and reads up to `128 MiB`.
3. **Descriptor Digest & Immutable Sealing:** Computes SHA-256 directly over the bytes read from the verified FD, executes `verify_signed_package_manifest`, writes verified bytes into `memfd_create(..., MFD_ALLOW_SEALING)`, and seals with `F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL`.
4. **Execution from Sealed `memfd`:** Bubblewrap mounts the sealed `memfd` read-only via `--perms 0555 --ro-bind-data <fd> /sensifai/bin/connector`. Subsequent disk tampering cannot affect the launched binary bytes.
