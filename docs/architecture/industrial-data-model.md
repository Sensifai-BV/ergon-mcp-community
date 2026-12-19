# Canonical Industrial Data Model & Provenance

## 1. Core Entities (ISA-95 Aligned)
- **Site & Gateway:** `(tenant_id, site_id)`, `gateway_id`, timezone, Purdue zone, `no_egress` flag, offline license state.
- **DataSource:** `(tenant_id, site_id, source_id)`, connector type/version, manifest SHA-256, endpoint allowlist, TLS/PKI profile, `CapabilityFlags`, rate limits.
- **AssetNode:** `(tenant_id, site_id, asset_path)` materialized ISA-95 path (`enterprise/site/area/line/unit/asset`), equipment class, Companion Spec URI, nameplate JSONB, and `AssetEdge` process DAG.
- **SignalTag:** `(tenant_id, tag_id)`, canonical metric name, `asset_path`, `source_id`, raw protocol address (`NodeId` / register map key), native datatype, UCUM engineering unit, scaling, operating limits, sensitivity label.
- **TelemetrySample:** `(tenant_id, tag_id, source_ts)`, `ingest_ts`, typed value columns (`float64`, `int64`, `bool`, `string`, `raw_json`), `DataQuality` (`GOOD`, `UNCERTAIN`, `BAD_COMM`, `BAD_CONFIG`, `STALE`), `protocol_status_code`.
- **AlarmEvent:** `(tenant_id, site_id, alarm_uid, active_ts)`, `asset_path`, ISA-18.2 state, priority, sanitized message, first-out group ID, clock-skew flag.
- **AuditRecord:** `(tenant_id, seq_no)`, `prev_sha256`, `record_sha256`, timestamp, caller `sub`, client ID, MCP tool, args hash, target assets, policy verdict, latency, W3C `trace_id`.

## 2. Non-Negotiable Data Invariants
1. **Never coerce bad quality to valid values:** Disconnected or failed reads return `BAD_COMM` / `STALE` with `null` value—never `0`.
2. **Preserve dual timestamps:** Always record both `source_timestamp_ns` (or flag `CLOCK_ORIGIN_INGEST` when protocol like Modbus lacks source timestamps) and `ingest_timestamp_ns`.
3. **Never aggregate incompatible units or modes:** Deterministic engines reject unit mismatches or >10% bad-quality coverage rather than silently interpolating.
4. **End-to-end ProvenanceEnvelope:** Every analytical response attaches `execution_id`, `engine_version`, `source_ids`, `exact_tags`, `window`, `data_quality_coverage_pct`, and `payload_sha256`.

## 3. Stage 02 Implementation Mapping (`crates/sensifai-domain`)
- **Implemented & Tested (`crates/sensifai-domain`, `#![forbid(unsafe_code)]`, zero infra deps):**
  - Validated NFC identifiers (`TenantId`, `SiteId`, `GatewayId`, `SourceId`, `TagId`, `AssetPath`) preserving multilingual names (`Müller_Pumpe_1`, `ラインA`, `خط_تولید_۱`) while failing closed on traversal, bidi controls, zero-width invisibles, and C0/C1 controls.
  - `TelemetrySample::new` rejects bad qualities carrying non-`Null` values (`QualityInvariantViolation`) and preserves `ClockOrigin`.
  - Context-aware `UntrustedIndustrialText` preserves `raw_source` + `raw_sha256` alongside escaped `safe_rendered` & untrusted JSON frames.
  - Deterministic `compute_oee`, `compute_energy_intensity`, `compute_isa18_alarm_health`, and `AuditRecord` hash chaining verified in unit tests.
- **Deferred to Stage 03+:** PostgreSQL / TimescaleDB / `pgvector` schema migrations and persistent storage adapters.
