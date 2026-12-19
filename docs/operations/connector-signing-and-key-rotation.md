# Operations: Connector Signing, Key Rotation & Revocation

Implemented in [manifest.rs](/crates/sensifai-connector-proto/src/manifest.rs).

## 1. Signing Model

- Release packages MUST ship with an offline-generated Ed25519 signature over `SignedConnectorPackageManifest::canonical_signing_bytes()`, binding schema version (`sensifai.manifest.v2`), `connector_id`, SemVer `connector_version`, OS/arch, lowercase hex `binary_sha256`, `contract_version`, `gateway_compat_range`, `key_id`, `signing_algorithm="ed25519"`, timestamps (`created_at_unix`, `expires_at_unix`), read-only `CapabilityFlags`, `resource_limits`, `runtime_requirements`, and `package_metadata`.
- Supervisor runtime environments **never hold private Ed25519 signing keys**; they hold only public `VerifyingKey` entries inside `SigningKeyTrustStore`.

## 2. Key Rotation Procedure

1. Generate new offline release signing keypair (`key-v2`) and publish its public `TrustedSigningKey { state: TrustedKeyState::Active }` to host trust store bundles.
2. Call `SigningKeyTrustStore::rotate_key("key-v1", grace_until_unix, key_v2)`:
   - Existing packages signed with `key-v1` transition to `TrustedKeyState::GraceRotated { retired_at_unix: grace_until_unix }` and continue validating strictly until `grace_until_unix`.
   - New releases must be signed by `key-v2`.
   - Once `now_unix > retired_at_unix`, verification rejects `key-v1` manifests (`ExpiredSigningKey`).

## 3. Emergency Key Revocation & Downgrade Floor

- To revoke a compromised key immediately, record `trust_store.revoke_key(key_id, now_unix, reason)`. Subsequent checks fail immediately (`RevokedSigningKey`) regardless of `valid_until_unix`.
- `VersionDowngradeGuard` maintains monotonic SemVer floors per `connector_id` so compromised older signed builds (even if still unexpired) cannot be replayed after upgrade.
