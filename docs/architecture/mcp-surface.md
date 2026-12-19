# MCP Surface & Deterministic-First AI Architecture

## 1. Protocol Compatibility Strategy
- **Primary Target:** MCP `2026-07-28` stateless core (Streamable HTTP + STDIO, `server/discover`, `Mcp-Method`/`Mcp-Name` header/body matching, `_meta` capabilities/W3C `traceparent`, `ttlMs`/`cacheScope`, JSON Schema 2020-12, MRTR elicitation, MCP Tasks).
- **Legacy Compatibility:** `2025-11-25` stateful shim verified in CI via `@modelcontextprotocol/conformance`.
- **Tools-First Fallback:** All 24 core workflows work completely through **Tools** alone; Resources, Prompts, Tasks, and MCP Apps (`ui://`) are progressive enhancements.

## 2. Curated Read-Only Tool Domains (24 Proposed Tools)
- **Discovery (`R0`/`R1`):** `list_sites_and_sources`, `search_assets`, `browse_asset_tags`, `get_asset_topology`, `diagnose_connection` (configured sources only, zero arbitrary IP scanning).
- **Monitoring (`R0`/`R1`):** `read_live_snapshot` (max 100 tags), `watch_asset_window` (max 20 tags / 60s), `get_equipment_status`, `list_active_alarms`, `check_data_quality`.
- **Historian (`R1`):** `query_historian_series` (mandatory server-side aggregation, max 2,000 buckets), `compare_time_windows`, `build_event_timeline`.
- **Intelligence (`R1`/`R0`):** `analyze_alarm_health` (ISA-18.2), `calculate_oee`, `investigate_downtime_rca`, `detect_asset_anomalies`, `analyze_energy_intensity`, `benchmark_peer_assets` (EE), `search_industrial_knowledge` (pgvector RAG).
- **Reporting (`R1`/`R2`):** `generate_operational_report`, `draft_maintenance_ticket` (uncommitted human-review draft only).
- **Governance (`R0`/`R2`):** `inspect_access_policy`, `query_audit_trail`.

## 3. Deterministic-First & AI Safety Rules
1. **Deterministic math first:** OEE, ISA-18.2 alarm metrics, energy intensity, and statistical drift run in pure deterministic code tested against golden vectors. LLMs never perform primary industrial arithmetic.
2. **Evidence-grounded LLM synthesis:** Every LLM narrative must cite exact tag IDs, values, source timestamps, and `DataQuality`. If evidence is missing, return `INSUFFICIENT_EVIDENCE`.
3. **Untrusted OT data:** Tag names, alarm descriptions, and manuals are wrapped in untrusted JSON data envelopes with zero-width/bidi Unicode stripped (`OWASP MCP06`).
4. **Offline & BYOM:** Hosted Sensifai LiteLLM is strictly optional; local vLLM/Ollama/OpenVINO endpoints are first-class.
