# Security, Authorization & Read-Only Enforcement

## 1. Structural Read-Only Enforcement (v1.x)
- **Zero write tools in MCP surface:** No `write_tag`, `set_setpoint`, `ack_alarm`, `reset_plc`, `run_sql`, or `exec_shell` tool schemas exist.
- **Zero write RPCs in Connector SDK:** `sensifai.connector.v1.IndustrialConnector` omits all write RPCs; `CapabilityFlags.supports_controlled_write` is enforced `false` at handshake.
- **Protocol-level read-only:** Connectors open read-only sessions/views; negative tests and static schema/binary audits verify absence of write paths in CI.

## 2. Authentication & Authorization
- **Transport:** Fail-closed TLS 1.3 (and OPC UA `SignAndEncrypt` with explicit PKI trust store; zero silent downgrade).
- **HTTP AuthN:** OAuth 2.1 Resource Server (`RFC 9728` Protected Resource Metadata, `RFC 8707` audience, `RFC 9207` `iss` validation, CIMD, PKCE). Local RBAC + static/local OIDC works offline.
- **AuthZ (PEP/PDP):** Deny-by-default (`default allow = false`). CE enforces local RBAC; EE embeds declarative policy evaluation (OPA/Rego) scoped by `tenant_id`, `site_id`, `asset_path`, tool risk tier, and row/rate budgets. Policy runs *before* connector access and *again* on cache reads (caller-keyed caching).

## 3. Tamper-Evident Audit & Supply Chain
- **Audit:** Append-only `AuditRecord` ledger with SHA-256 hash chaining (`prev_sha256` → `record_sha256`), secret redaction, W3C `trace_id`, and optional EE SIEM/OTLP export with GDPR PII pseudonymization.
- **Air-Gap:** `SENSIFAI_NO_EGRESS=1` disables all outbound internet/telemetry/OIDC/cloud-LLM calls at startup.
- **Supply Chain (EU CRA Art. 14/24 readiness):** Locked dependencies, CycloneDX SBOM, Cosign signatures, SLSA provenance, and automated CVE/Promptfoo/fuzzing gates.

## 4. Stage 02 Implementation Mapping (`sensifai-policy-regorus`, `sensifai-application`, `scripts/ci/`)
- **Implemented & Tested:**
  - Structural read-only locks across `CapabilityFlags::ensure_v1_read_only`, `connector.proto`, and `OperationalSafetyConstraint`.
  - 3-layer separation (`AuthenticationContext` vs. `AuthorizationDecision` via Regorus SHA-256 `PolicyBundle` vs. non-bypassable `OperationalSafetyConstraint`); zero LLM code on auth or read paths.
  - `GatewayConfig::validate()` enforces `SENSIFAI_NO_EGRESS=1` loopback-only constraints, non-wildcard endpoints, and primary protocol boundaries (`§6`).
  - Automated CI gates (`scripts/ci/check-architecture-and-licenses.py`, `.github/workflows/ci-security-gates.yml`, `deny.toml`) verifying domain purity, CE/EE separation, CycloneDX SBOM, and offline Trivy scan.
- **Deferred to Stage 05–06:** OAuth 2.1 HTTP server middleware, TLS 1.3 MCP listener, Promptfoo CI suite, and Cosign signing.
