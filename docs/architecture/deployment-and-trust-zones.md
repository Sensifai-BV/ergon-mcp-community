# Deployment Topologies & OT Trust Zones

## 1. Approved Placement Patterns
1. **Pattern A — Level 3.5 Industrial DMZ (IDMZ):** Gateway sits in IDMZ; terminates HTTPS/TLS 1.3 MCP + OAuth 2.1 from Level 4 IT/AI hosts; reads from Level 3 historian replica, UNS broker, or sanctioned OPC UA server via mutual X.509 `SignAndEncrypt`. Zero Level 4 traffic reaches Level 1/2 PLCs directly.
2. **Pattern B — Behind Hardware Optical Data Diode (SL3/SL4 / ANSSI Class 4):** Unidirectional optical diode mirrors Level 3 historian/OPC UA/alarm streams one-way to IT/DMZ receiver; Gateway reads from the mirror with zero physical return channel.
3. **Pattern C — Air-Gapped Level 3 (`SENSIFAI_NO_EGRESS=1`):** Standalone Gateway + local LLM (vLLM/Ollama) + offline Ed25519 EE license (if EE) + local Zot OCI registry. All outbound internet, external OIDC, and cloud telemetry are blocked at startup.
4. **Pattern D — Hybrid Multi-Site Outbound Mesh (EE):** Edge Gateways initiate outbound-only TLS/mTLS NATS Leaf connections (TCP 443) to Central Enterprise Control Plane; zero inbound OT firewall ports opened.

## 2. Prohibited Paths (Non-Negotiable)
- **Zero direct Safety Instrumented System (SIS) connection** (IEC 61511 / IEC 62443-3-2 ZCR 3.3). Trip/bypass visibility only via BPCS historian mirror or optical diode.
- **Zero direct Level 4 / Cloud AI access to Level 1 PLCs** (Modbus 502, S7 102, FINS 9600).
- **Zero cloud-initiated inbound firewall rules into OT.**
- **Zero remote Windows DCOM across zone firewalls.**
- **Zero arbitrary subnet scanning / IP probing.**

## 3. Documented Ports & Directionality (Baseline)

| Conduit | Protocol / Port | Direction | Security Control |
|---|---|---|---|
| AI Host / Client → Gateway | HTTPS / Streamable HTTP (443) | L4 → L3.5 IDMZ (or Localhost/LAN in L3) | TLS 1.3 + OAuth 2.1 (RFC 8707/9207) |
| Gateway → OPC UA Server | UA-TCP (`opc.tcp`, 4840) | L3.5 → L3 | X.509v3 `SignAndEncrypt` (fail-closed) |
| Gateway → Modbus TCP / TLS | TCP 502 (isolated L2/L3) / TCP 802 | Gateway → Allowlisted IP only | Explicit IP allowlist; TLS 1.3 mTLS on 802 |
| Gateway → MQTT / Sparkplug Broker | MQTTS (TCP 8883) | Outbound to Broker | TLS 1.3 + Client Cert / ACLs |
| Edge Gateway → Enterprise Hub (EE) | NATS Leaf over TLS (TCP 443) | Outbound-only L3.5 → Hub | mTLS + NATS account isolation |
