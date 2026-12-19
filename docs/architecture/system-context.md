# System Context & Integration Boundaries

## 1. Hexagonal Layering (Core Gateway)
- **Domain:** Pure industrial entities (`Site`, `Gateway`, `DataSource`, `AssetNode`, `SignalTag`, `TelemetrySample`, `AlarmEvent`, `ProvenanceEnvelope`, `AuditRecord`), invariants (quality preservation, unit compatibility, read-only enforcement). Zero imports of HTTP, SQL, gRPC, NATS, OPA, Logto, Gatekeeper, LiteLLM, or protocol SDKs.
- **Application:** Use cases (discovery, bounded snapshot/history, deterministic OEE/ISA-18.2/energy, RCA orchestration), ports (`ConnectorPort`, `HistorianPort`, `PolicyPort`, `AuditPort`, `InferencePort`, `IdentityProviderPort`, `EntitlementPort`), budgets, and rate limits.
- **Infrastructure:** PostgreSQL/TimescaleDB/`pgvector`, NATS JetStream, embedded policy engine (OPA or Cedar/Rego), OTel exporter, hash-chained audit store, local/BYOM LLM client, and optional Sensifai platform adapters.
- **Adapters / Delivery:** Dual-Era MCP server (Streamable HTTP + STDIO), Admin/GitOps REST API, optional CESMII i3X v1.0, optional Web UI/BFF, and out-of-process Connector Supervisor.

## 2. Sensifai Platform Integration Boundary Map

```mermaid
flowchart LR
    subgraph OT["Customer OT / Approved Industrial Zone (Autonomous Read-Only)"]
        SRC["PLCs / SCADA / Historians"]
        CONN["Isolated Read-Only Connectors"]
        GW["Sensifai Industrial MCP Gateway"]
        LOCAL_AUTH["Local RBAC / Offline Policy"]
        LOCAL_AI["Local / BYOM LLM (vLLM / Ollama)"]
        SRC --> CONN --> GW
        LOCAL_AUTH --> GW
        LOCAL_AI -. optional .-> GW
    end

    subgraph PLATFORM["Optional External Sensifai Platform (Never on OT Hot Path)"]
        LOGTO["Logto OIDC (auth.sensifai.com)"]
        GK["Gatekeeper REST API (gatekeeper.sensifai.com)"]
        MKT["Sensifai Marketplace (sensifai.com)"]
        LITE["Sensifai LiteLLM (llm.sensifai.com)"]
    end

    GW -. "Optional Hosted EE SSO (OIDC + PKCE)" .-> LOGTO
    GW -. "Optional Commercial Metering (Async, Never Raw Telemetry)" .-> GK
    GW -. "Optional Connected Inference (Scoped Virtual Key)" .-> LITE
    MKT --> GK
    MKT --> LOGTO
```

| External System | Boundary Role | Auth / Credential | OT Hot-Path Rule |
|---|---|---|---|
| **Logto** | End-user OIDC login for hosted/connected Enterprise control plane | `client_id`, `client_secret` (server-side only), Auth Code + PKCE, JWKS | Never required for local/air-gapped gateway operation |
| **Gatekeeper** | Server-to-server subscription/usage metering (only if commercial model uses it) | App-scoped `X-API-Key: smp_live_...` (server-side only) | Never meter raw telemetry; never block OT reads on outage |
| **Marketplace** | Future app listing, price models, OAuth metadata | Marketplace MCP tools (gated by explicit owner approval) | Not a build dependency; submission workflow deferred post-build |
| **LiteLLM** | Optional hosted LLM inference proxy (`https://llm.sensifai.com/`) | Scoped Virtual Key (`sk-...`); `LITELLM_MASTER_KEY` forbidden in product | Optional; deterministic tools & local/BYOM LLMs work offline |

## 3. Stage 02 Workspace Mapping
- **Community Core (`Cargo.toml` root, Apache-2.0):** `crates/sensifai-domain` (pure domain), `crates/sensifai-connector-proto` (Protobuf v1 + transport/manifest), `crates/sensifai-application` (ports, local offline defaults, use cases), `crates/sensifai-policy-regorus` (Regorus adapter), `crates/sensifai-arch-tests` (boundary/E2E suite).
- **Enterprise edition (commercial, separate repository):** consumes only the public Community traits (`EntitlementPort`) and is never part of a Community build.
- **Not Yet Implemented (Stage 03–06):** Production DBs, runtime connector binaries, MCP HTTP/STDIO delivery daemon, Web UI/BFF, and optional Logto/Gatekeeper/LiteLLM adapters.
